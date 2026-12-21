import base64,copy,json,hashlib,sys,tempfile,unittest,subprocess
from pathlib import Path
from unittest.mock import patch
import gate11_vendor as v
H=Path(__file__).parent
G=json.loads((H/'MAC_GATE11_PROVENANCE_AUDIT.json').read_bytes())['guest']
REQ=json.loads((H/'GATE11_INSTALLATION_ADMISSION_REQUEST.json').read_bytes())
ROW=json.loads((H/'APPARMOR_SIGNED_INDEX_RECORD.json').read_bytes())
ARGS=[(H/n).read_bytes() for n in ('APPARMOR_SUCCESS_OUTER.zip','DAY04_GATE11_ADMISSION_xlw3260h.zip','MAC_GATE11_APPARMOR_SUCCESS_AUDIT.json','apparmor_6.0.0~alpha1-0ubuntu4_arm64.deb')]+[G,ROW]
N='1'*64
M='25 23 0:25 / /sys/kernel/security rw,nosuid,nodev,noexec,relatime - securityfs securityfs rw'
def result(text='podman (unconfined)\ncrun (unconfined)\n'):
 return dict(schema='DAY04_GATE11_LOADED_POLICY_GUEST_V1',nonce=N,before=G['before'],after=G['after'],files={p:G['files'][p] for p in v.POLICY_PATHS},mount=[M],profiles=dict(state='READ',text=text,sha256=v.e.sha(text.encode())),installation_authorized=False,policy_changed=False,runc_executed=False)
def check(r):return v.policy_review(json.dumps(r).encode(),N,G)
def release(h='a'*64,n=100,arch='arm64',origin='Docker',suite='stonking'):
 return f'Origin: {origin}\nSuite: {suite}\nCodename: {suite}\nArchitectures: {arch}\nComponents: stable\nSHA256:\n {h} {n} {v.INDEX}\n'.encode()
def idx(path=None,version=v.VERSION,arch='arm64'):
 return f'Package: containerd.io\nVersion: {version}\nArchitecture: {arch}\nFilename: {path or v.DEB_PATHS[0]}\nSize: 123\nSHA256: {"a"*64}\nDescription: fixture\n\n'.encode()
def select(b):return v.select_package(b,v.e.sha(b),len(b))
def armor(b):return b'-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n'+base64.b64encode(b)+b'\n-----END PGP PUBLIC KEY BLOCK-----\n'
class Vendor(unittest.TestCase):
 def test_exact_intake(self):
  p,r=v.intake(*ARGS);self.assertEqual(r['manifest_checks'],125);self.assertEqual(r['mirrors'],128);self.assertEqual(set(p['file_matches']),v.a.TARGETS['apparmor']);self.assertFalse(r['content_rechecked'])
 def test_bad_outer(self):
  with self.assertRaisesRegex(ValueError,'APPARMOR_SUCCESS_PIN'):v.intake(b'',*ARGS[1:])
 def test_bad_deb(self):
  x=list(ARGS);x[3]=b''
  with self.assertRaisesRegex(ValueError,'APPARMOR_SUCCESS_PIN'):v.intake(*x)
 def test_bad_event(self):
  x=list(ARGS);x[1]=b''
  with self.assertRaisesRegex(ValueError,'APPARMOR_SUCCESS_PIN'):v.intake(*x)
 def test_armor(self):self.assertEqual(v.armor(armor(b'public key fixture')),b'public key fixture')
 def test_armor_trailing(self):
  with self.assertRaisesRegex(ValueError,'ARMOR'):v.armor(armor(b'x')+b'garbage')
 def test_armor_crc(self):
  with self.assertRaisesRegex(ValueError,'ARMOR_CRC'):v.armor(armor(b'x').replace(b'-----END',b'=AAAA\n-----END'))
 def test_scope(self):
  self.assertTrue(all(v.allowed(x) for x in ('gpg',v.DIST+'InRelease',v.DIST+v.INDEX,*v.DEB_PATHS)));self.assertFalse(v.allowed('https://example.com/'));self.assertFalse(v.allowed('../gpg'))
 def test_scope_reject_before_network(self):
  with patch.object(v.urllib.request,'build_opener') as op:
   with self.assertRaisesRegex(ValueError,'VENDOR_SCOPE'):v.fetch_direct('evil',100,False)
   op.assert_not_called()
 def test_release(self):self.assertEqual(v.index_pin(release()),('a'*64,100))
 def test_release_wrong_origin(self):
  with self.assertRaisesRegex(ValueError,'VENDOR_RELEASE_IDENTITY'):v.index_pin(release(origin='other'))
 def test_release_wrong_arch(self):
  with self.assertRaisesRegex(ValueError,'VENDOR_RELEASE_IDENTITY'):v.index_pin(release(arch='amd64'))
 def test_release_wrong_suite(self):
  with self.assertRaisesRegex(ValueError,'VENDOR_RELEASE_IDENTITY'):v.index_pin(release(suite='noble'))
 def test_release_duplicate(self):
  with self.assertRaises(ValueError):v.index_pin(release()+b'SHA256:\n '+b'a'*64+b' 100 '+v.INDEX.encode()+b'\n')
 def test_release_bad_pin(self):
  with self.assertRaisesRegex(ValueError,'VENDOR_INDEX_PIN'):v.index_pin(release(h='a'*63))
 def test_docker_path(self):self.assertEqual(select(idx())['filename'],v.DEB_PATHS[0]);self.assertEqual(select(idx(v.DEB_PATHS[1]))['filename'],v.DEB_PATHS[1])
 def test_wrong_version(self):
  with self.assertRaisesRegex(ValueError,'VENDOR_EXACT_VERSION_UNAVAILABLE'):select(idx(version='2.0'))
 def test_wrong_arch(self):
  with self.assertRaisesRegex(ValueError,'VENDOR_EXACT_VERSION_UNAVAILABLE'):select(idx(arch='amd64'))
 def test_duplicate_row(self):
  with self.assertRaisesRegex(ValueError,'VENDOR_EXACT_VERSION_UNAVAILABLE'):select(idx()*2)
 def test_bad_path(self):
  with self.assertRaisesRegex(ValueError,'VENDOR_DEB_PATH'):select(idx('pool/../x.deb'))
 def test_index_hash(self):
  with self.assertRaisesRegex(ValueError,'VENDOR_INDEX_BYTES'):v.select_package(idx(),'a'*64,len(idx()))
 def test_policy_pin_before_fetch(self):
  with tempfile.TemporaryDirectory() as d,patch.object(v,'fetch') as fetch:
   p=Path(d);(p/'vendor-policy.json').write_bytes(b'{}')
   with self.assertRaisesRegex(ValueError,'VENDOR_POLICY_PIN'):v.acquire(p,'a'*64,'/usr/bin/gpgv',G,None,p,p,lambda _:None)
   fetch.assert_not_called()
 def test_loaded_names(self):
  r=check(result());self.assertEqual(r['loaded_count'],2);self.assertEqual(r['loaded_names'],{'podman':'unconfined','crun':'unconfined'});self.assertFalse(r['kernel_confinement_verified'])
 def test_enforce_not_attestation(self):
  r=check(result('podman (enforce)\ncrun (enforce)\n'));self.assertEqual(r['loaded_count'],2);self.assertFalse(r['loaded_policy_attested']);self.assertFalse(r['kernel_confinement_verified'])
 def test_permission_denied(self):
  r=result();r['profiles']=dict(state='UNREADABLE',errno=13);x=check(r);self.assertEqual(x['loaded_count'],0);self.assertEqual(x['profiles_state'],'UNREADABLE')
 def test_no_mount(self):
  r=result();r['mount']=[];self.assertEqual(check(r)['loaded_count'],0)
 def test_wrong_nonce(self):
  r=result();r['nonce']='2'*64
  with self.assertRaisesRegex(ValueError,'POLICY_BINDING'):check(r)
 def test_baseline_drift(self):
  r=copy.deepcopy(result());r['after']['restriction']='0'
  with self.assertRaisesRegex(ValueError,'POLICY_BINDING'):check(r)
 def test_file_drift(self):
  r=copy.deepcopy(result());r['files']['/usr/bin/runc']['file']['sha256']='a'*64
  with self.assertRaisesRegex(ValueError,'POLICY_FILE_DRIFT'):check(r)
 def test_profile_hash(self):
  r=result();r['profiles']['sha256']='a'*64
  with self.assertRaisesRegex(ValueError,'PROFILE_STREAM'):check(r)
 def test_duplicate_profile(self):
  with self.assertRaisesRegex(ValueError,'PROFILE_DUPLICATE'):check(result('podman (enforce)\npodman (complain)\n'))
 def test_mutation_flag(self):
  r=result();r['policy_changed']=True
  with self.assertRaisesRegex(ValueError,'POLICY_BINDING'):check(r)
 def test_payload(self):
  b=v.payload((H/'retained_dpkg.py').read_bytes(),G['before']);self.assertLess(len(b),32768);self.assertIn(b'/sys/kernel/security/apparmor/profiles',b);self.assertIn('StrictHostKeyChecking=yes',v.ib.command(N));self.assertNotIn(b'aa-enforce',b)
 def test_manual_network_error(self):
  s=v.ReviewState(REQ,{});s.consent(lambda *x:None,'LAB_GATE11_INSTALLATION_ADMISSION_REVIEW_ONLY');s.error='HTTP 403';d=s.disposition();self.assertTrue(d['manual_review']);self.assertNotIn('MANUAL_REVIEW_NOT_GIVEN',d['blockers']);self.assertFalse(d['installation_authorized']);self.assertEqual(d['review_error'],'HTTP 403')
 def test_manual_refusal(self):
  s=v.ReviewState(REQ,{})
  def refuse(*x):raise ValueError('CONSENT_REQUIRED')
  with self.assertRaisesRegex(ValueError,'CONSENT_REQUIRED'):s.consent(refuse,'LAB_GATE11_INSTALLATION_ADMISSION_REVIEW_ONLY')
  self.assertIn('MANUAL_REVIEW_NOT_GIVEN',s.disposition()['blockers'])
 def test_consent_before_ssh(self):
  with patch.object(v.raw,'capture') as cap:
   def refuse(t):raise ValueError('CONSENT_REQUIRED')
   with self.assertRaisesRegex(ValueError,'CONSENT_REQUIRED'):v.loaded(G,b'',None,refuse)
   cap.assert_not_called()
