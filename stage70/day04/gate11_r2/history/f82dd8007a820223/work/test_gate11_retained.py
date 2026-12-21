import unittest,os,json,copy,hashlib
from pathlib import Path
from unittest.mock import patch
import gate11_retained as r
H=Path(__file__).parent
AUD=(H/'MAC_GATE11_ISOLATED_APT_AUDIT.json').read_bytes();A=json.loads(AUD);PLAN=A['plan'];INDEX=(H/'current_projection.Packages').read_bytes()
class Retained(unittest.TestCase):
 def test_archive_bad_bytes(self):
  with self.assertRaisesRegex(ValueError,'RETAINED_INPUT_PIN'):r.input_archive(b'x',AUD)
 def test_bad_audit(self):
  with self.assertRaisesRegex(ValueError,'RETAINED_INPUT_PIN'):r.input_archive(b'x',b'{}')
 def test_segment_count(self):
  with self.assertRaisesRegex(ValueError,'SEGMENT_COUNT'):r.assemble([b'a'])
 def test_segment_type(self):
  with self.assertRaisesRegex(ValueError,'SEGMENT_COUNT'):r.assemble([b'a',bytearray(b'b')])
 def test_segment_pin(self):
  with self.assertRaisesRegex(ValueError,'RETAINED_ASSEMBLY_PIN'):r.assemble([b'a',b'b'])
 def test_package_exact(self):
  b=b'abc';p=dict(package='crun',version='1',architecture='arm64',size=len(b),sha512=hashlib.sha512(b).hexdigest(),sha256=r.e.sha(b));self.assertEqual(r.match_package(p,p,b),p['sha256'])
 def test_package_bytes(self):
  b=b'abc';p=dict(package='crun',version='1',architecture='arm64',size=3,sha512=hashlib.sha512(b).hexdigest(),sha256=r.e.sha(b))
  with self.assertRaisesRegex(ValueError,'RETAINED_PACKAGE_BINDING'):r.match_package(p,p,b'abd')
 def test_package_signed_hash(self):
  b=b'abc';p=dict(package='crun',version='1',architecture='arm64',size=3,sha512='0'*128,sha256=r.e.sha(b))
  with self.assertRaisesRegex(ValueError,'DEB_BYTES'):r.match_package(p,p,b)
 def test_package_version(self):
  p=dict(package='crun',version='1',architecture='arm64',size=3,sha512='0'*128,sha256='0'*64)
  with self.assertRaisesRegex(ValueError,'RETAINED_PACKAGE_BINDING'):r.match_package(p,dict(p,version='2'),b'abc')
 def test_package_architecture(self):
  p=dict(package='crun',version='1',architecture='arm64',size=3,sha512='0'*128,sha256='0'*64)
  with self.assertRaisesRegex(ValueError,'RETAINED_PACKAGE_BINDING'):r.match_package(p,dict(p,architecture='amd64'),b'abc')
 def test_package_name(self):
  p=dict(package='crun',version='1',architecture='arm64',size=3,sha512='0'*128,sha256='0'*64)
  with self.assertRaisesRegex(ValueError,'RETAINED_PACKAGE_BINDING'):r.match_package(p,dict(p,package='runc'),b'abc')
 def test_historical_plan_count(self):self.assertEqual(len(r.iso.items_for(PLAN)),12)
 def test_baseline(self):self.assertEqual(PLAN['baseline_sha256'],r.g.gp.STATUS_PIN)
 def test_runtime(self):self.assertEqual(PLAN['runtime'],'crun');self.assertTrue(PLAN['containerd_io_retained'])
 def test_edges(self):self.assertEqual(PLAN['edges_count'],2712);self.assertEqual(PLAN['issues'],[])
 def test_projection(self):self.assertEqual(len(INDEX),18644);self.assertEqual(len(INDEX.strip().split(b'\n\n')),12)
 def test_nonmac(self):
  with patch.object(r.sys,'platform','linux'),patch.object(r,'review') as review:
   with self.assertRaisesRegex(ValueError,'MAC_ONLY'):r.run(None,None,None,None,None,None,None,None,None,None,None)
   review.assert_not_called()
 def test_refused_consent(self):
  def consent(t):raise ValueError('CONSENT_REQUIRED')
  with patch.object(r.sys,'platform','darwin'),patch.object(r,'review') as review:
   with self.assertRaisesRegex(ValueError,'CONSENT_REQUIRED'):r.run(None,None,None,None,None,None,None,None,None,None,consent)
   review.assert_not_called()
 def test_no_network_or_install(self):
  with patch.object(r.sys,'platform','darwin'),patch.object(r,'review',return_value=({'plan':PLAN,'installation_authorized':False},INDEX)),patch.object(r.raw,'write_json'),patch.object(r.raw,'put'),patch.object(r.iso,'simulate_guest',return_value={'installation_authorized':False}) as sim,patch.object(r.g,'fetch_deb',side_effect=AssertionError('network')):
   tokens=[];v=r.run(None,None,None,None,None,None,None,None,None,Path('/tmp'),tokens.append);self.assertEqual(tokens,['LAB_GATE11_RETAINED_OFFLINE_REVIEW']);self.assertFalse(v['installation_authorized']);sim.assert_called_once()
 def test_review_failure_no_ssh(self):
  with patch.object(r.sys,'platform','darwin'),patch.object(r,'review',side_effect=ValueError('bad signature')),patch.object(r.iso,'simulate_guest') as sim:
   with self.assertRaisesRegex(ValueError,'bad signature'):r.run(None,None,None,None,None,None,None,None,None,None,lambda t:None)
   sim.assert_not_called()
