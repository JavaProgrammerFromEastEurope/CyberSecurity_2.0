import unittest,json,copy,sys
from pathlib import Path
from unittest.mock import patch
import gate11_admission as a
H=Path(__file__).parent
REQ=json.loads((H/'GATE11_INSTALLATION_ADMISSION_REQUEST.json').read_bytes())
class Admission(unittest.TestCase):
 def test_invalid_event(self):
  with self.assertRaisesRegex(ValueError,'SUCCESS_INPUT_PIN'):a.intake(b'',b'',None,None,None)
 def test_invalid_audit(self):
  with self.assertRaisesRegex(ValueError,'SUCCESS_INPUT_PIN'):a.intake((H/(a.RUN+'.zip')).read_bytes(),b'{}',None,None,None)
 def test_exact_intake(self):
  audit=(H/'MAC_GATE11_RETAINED_APT_SUCCESS_AUDIT.json').read_bytes();g=json.loads(audit)['guest'];pkg,v=a.intake((H/(a.RUN+'.zip')).read_bytes(),audit,g,(H/'retained_dpkg.py').read_bytes(),(H/'current_projection.Packages').read_bytes());self.assertEqual(v['manifest_checks'],61);self.assertEqual(v['apt']['inst'],12);self.assertEqual(v['apt']['conf'],12);self.assertEqual(a.request(pkg,g,{'releases':REQ['releases']}),REQ)
 def test_wrong_baseline(self):
  audit=(H/'MAC_GATE11_RETAINED_APT_SUCCESS_AUDIT.json').read_bytes();g=json.loads(audit)['guest'];g['before']['uid']=0
  with self.assertRaisesRegex(ValueError,'SUCCESS_BASELINE'):a.intake((H/(a.RUN+'.zip')).read_bytes(),audit,g,(H/'retained_dpkg.py').read_bytes(),(H/'current_projection.Packages').read_bytes())
 def test_wrong_worker(self):
  audit=(H/'MAC_GATE11_RETAINED_APT_SUCCESS_AUDIT.json').read_bytes();g=json.loads(audit)['guest']
  with self.assertRaisesRegex(ValueError,'SUCCESS_PAYLOAD'):a.intake((H/(a.RUN+'.zip')).read_bytes(),audit,g,b'x',(H/'current_projection.Packages').read_bytes())
 def test_wrong_projection(self):
  audit=(H/'MAC_GATE11_RETAINED_APT_SUCCESS_AUDIT.json').read_bytes();g=json.loads(audit)['guest']
  with self.assertRaisesRegex(ValueError,'SUCCESS_PROJECTION'):a.intake((H/(a.RUN+'.zip')).read_bytes(),audit,g,b'x',b'x')
 def test_request_pins(self):self.assertEqual(REQ['simulation_sha256'],a.PIN);self.assertEqual(len(REQ['packages']),12);self.assertEqual(len(REQ['releases']),3);self.assertEqual(REQ['runtime'],'crun');self.assertTrue(REQ['containerd_io_retained']);self.assertFalse(REQ['installation_authorized'])
 def test_request_hash(self):self.assertEqual(a.f.hashobj(REQ),'40286ab6c99efa14ae458565644019d3b3eb11cff1b1f9047d0b3f045aa82586')
 def test_no_inputs(self):
  v=a.disposition(REQ,{},'NOT_ESTABLISHED');self.assertEqual(len(v['blockers']),8);self.assertFalse(v['installation_authorized']);self.assertFalse(v['mutation_dispatched']);self.assertEqual(v['gate11'],0)
 def test_all_claims_still_block(self):
  v=a.disposition(REQ,dict(apparmor=True,**{'containerd.io':True}),'CANDIDATE_EXTERNAL_WITNESS_CLAIM_NOT_COMMISSIONED',True);self.assertFalse(v['installation_authorized']);self.assertIn('INDEPENDENT_FRESHNESS_NOT_ESTABLISHED',v['blockers']);self.assertEqual(v['hardware_rollback_pass'],0)
 def test_forged_freshness(self):
  with self.assertRaisesRegex(ValueError,'FRESHNESS_CLAIM_SCOPE'):a.disposition(REQ,{},'INDEPENDENTLY_ESTABLISHED',True)
 def test_manual_not_permit(self):self.assertFalse(a.disposition(REQ,{},'NOT_ESTABLISHED',True)['installation_authorized'])
 def test_provenance_match(self):
  for n,targets in a.TARGETS.items():
   v=a.exact_matches(dict(package=n,control_identity_verified=True,file_matches={t:dict(matches=True,sha256='a'*64,observed_sha256='a'*64) for t in targets}),n);self.assertFalse(v['loaded_profile_verified']);self.assertFalse(v['installation_authorized'])
 def test_empty_targets(self):
  with self.assertRaisesRegex(ValueError,'PROVENANCE_CONTENT_MISMATCH'):a.exact_matches(dict(package='apparmor',control_identity_verified=True,file_matches={}), 'apparmor')
 def test_mismatch(self):
  with self.assertRaisesRegex(ValueError,'PROVENANCE_CONTENT_MISMATCH'):a.exact_matches(dict(package='containerd.io',control_identity_verified=True,file_matches={'/usr/bin/runc':dict(matches=True,sha256='a'*64,observed_sha256='b'*64)}),'containerd.io')
 def test_wrong_package(self):
  with self.assertRaisesRegex(ValueError,'PROVENANCE_CONTENT_MISMATCH'):a.exact_matches(dict(package='runc',control_identity_verified=True,file_matches={}), 'containerd.io')
 def test_wrong_control(self):
  with self.assertRaisesRegex(ValueError,'PROVENANCE_CONTENT_MISMATCH'):a.exact_matches(dict(package='containerd.io',control_identity_verified=False,file_matches={}), 'containerd.io')
 def test_apparmor_record(self):
  p=json.loads((H/'APPARMOR_SIGNED_INDEX_RECORD.json').read_bytes());self.assertEqual((p['package'],p['version'],p['architecture']),('apparmor',a.g.APPARMOR,'arm64'));self.assertEqual(len(p['sha512']),128);self.assertGreater(p['size'],0)
 def test_nonmac(self):
  with patch.object(a.sys,'platform','linux'),patch.object(a.g,'trust_review') as call:
   with self.assertRaisesRegex(ValueError,'MAC_ONLY'):a.run(None,None,None,None,None,None,None,None,None,None,None)
   call.assert_not_called()
 def test_consent_denied(self):
  def refuse(t):raise ValueError('CONSENT_REQUIRED')
  with patch.object(a.sys,'platform','darwin'),patch.object(a.r,'input_archive') as call:
   with self.assertRaisesRegex(ValueError,'CONSENT_REQUIRED'):a.run(None,None,None,None,None,None,None,None,None,None,refuse)
   call.assert_not_called()
