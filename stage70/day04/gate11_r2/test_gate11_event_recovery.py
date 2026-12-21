import io,json,os,shutil,stat,unittest,zipfile
from pathlib import Path
from unittest.mock import patch
import gate11_event_recovery as v
D=Path(__file__).parent
OUT=(D/'Archive(20261201-195714).zip').read_bytes()
FPR=v.PRIMARY;SUB=v.SUBKEY

def records(primary=FPR,sub=SUB,status='-'):
    return (f'pub:{status}:4096:1:x:1:::::::s:\nfpr:::::::::{primary}:\nsub:-:4096:1:y:1:::::::s:\nfpr:::::::::{sub}:\n').encode()
def makezip(items):
    p=io.BytesIO()
    with zipfile.ZipFile(p,'w') as z:
        for k,b in items:z.writestr(k,b)
    return p.getvalue()
class Intake(unittest.TestCase):
    def test_exact(self):
        r=v.reconcile(OUT);self.assertEqual((r['manifest_checks'],r['mirrored_files']),(68,69));self.assertEqual(r['matrix_groups'],'10/18');self.assertEqual(r['gate11'],0);self.assertFalse(r['installation_authorized'])
    def test_wrong_bytes(self):
        with self.assertRaisesRegex(ValueError,'OUTER_PIN'):v.reconcile(OUT[:-1]+bytes([OUT[-1]^1]))
    def test_truncate(self):
        with self.assertRaisesRegex(ValueError,'OUTER_PIN'):v.reconcile(OUT[:-1])
    def test_duplicate_json(self):
        with self.assertRaisesRegex(ValueError,'DUPLICATE_JSON_KEY'):v.strict(b'{"a":1,"a":2}')
    def test_nonfinite_json(self):
        with self.assertRaisesRegex(ValueError,'NONFINITE_JSON'):v.strict(b'{"a":NaN}')
    def test_zip_path(self):
        for n in ('../escape','/absolute','abc\\def'):
            with self.subTest(n=n),self.assertRaisesRegex(ValueError,'ZIP_PATH'):v.archive(makezip([(n,b'x')]))
    def test_zip_symlink(self):
        p=io.BytesIO();i=zipfile.ZipInfo('link');i.create_system=3;i.external_attr=(stat.S_IFLNK|0o777)<<16
        with zipfile.ZipFile(p,'w') as z:z.writestr(i,b'target')
        with self.assertRaisesRegex(ValueError,'ZIP_PATH'):v.archive(p.getvalue())
    def test_manifest(self):
        f={'a':b'x','m':(v.sha(b'x')+'  a\n').encode()};self.assertEqual(v.manifest(f,'m',count=1),1)
    def test_manifest_missing(self):
        with self.assertRaisesRegex(ValueError,'MANIFEST_COVERAGE'):v.manifest({'a':b'x','m':b''},'m')
    def test_manifest_bad(self):
        with self.assertRaisesRegex(ValueError,'MANIFEST_ENTRY'):v.manifest({'a':b'x','m':('0'*64+'  a\n').encode()},'m')
    def test_manifest_duplicate(self):
        with self.assertRaisesRegex(ValueError,'MANIFEST_ENTRY'):v.manifest({'a':b'x','m':((v.sha(b'x')+'  a\n')*2).encode()},'m')
    def test_manifest_extra(self):
        with self.assertRaisesRegex(ValueError,'MANIFEST_COVERAGE'):v.manifest({'a':b'x','b':b'y','m':(v.sha(b'x')+'  a\n').encode()},'m')
    def test_key_match(self):
        r=v.parse_fingerprints(records());self.assertEqual(r['primary'],FPR);self.assertFalse(r['independent_approval']);self.assertFalse(r['revocation_currently_verified'])
    def test_key_wrong_primary(self):
        with self.assertRaisesRegex(ValueError,'KEY_FINGERPRINT_MISMATCH'):v.parse_fingerprints(records('A'*40))
    def test_key_wrong_subkey(self):
        with self.assertRaisesRegex(ValueError,'KEY_FINGERPRINT_MISMATCH'):v.parse_fingerprints(records(sub='B'*40))
    def test_key_revoked(self):
        with self.assertRaisesRegex(ValueError,'KEY_STATUS'):v.parse_fingerprints(records(status='r'))
    def test_key_expired(self):
        with self.assertRaisesRegex(ValueError,'KEY_STATUS'):v.parse_fingerprints(records(status='e'))
    def test_key_duplicate(self):
        with self.assertRaisesRegex(ValueError,'KEY_FINGERPRINT_MISMATCH'):v.parse_fingerprints(records()*2)
    def test_key_orphan_fpr(self):
        with self.assertRaisesRegex(ValueError,'KEY_FPR'):v.parse_fingerprints(('fpr:::::::::'+FPR+':\n').encode())
    def test_key_missing_subkey(self):
        with self.assertRaisesRegex(ValueError,'KEY_FINGERPRINT_MISMATCH'):v.parse_fingerprints(records().split(b'sub:')[0])
    def test_gpg_precheck(self):
        with self.assertRaisesRegex(ValueError,'GPG_BINARY'):v.inspect_key(b'',Path('relative'))
    def test_actual_key(self):
        binary=shutil.which('gpg');self.assertIsNotNone(binary,'GPG_REQUIRED_FOR_REAL_KEY_INSPECTION');z=v.archive(OUT);r=v.inspect_key(z[v.PREFIX+'vendor-network-key.asc'],Path(binary).absolute());self.assertEqual(r['exitcode'],0);self.assertEqual(r['primary'],FPR);self.assertFalse(r['independent_approval'])
    def test_policy_not_attested(self):
        r=v.reconcile(OUT);self.assertEqual(r['loaded_policy'],'UNREADABLE');self.assertFalse(r['kernel_confinement_verified'])
    def test_oci_not_closed(self):
        r=v.reconcile(OUT);self.assertEqual(r['oci_inventory_count'],20);self.assertFalse(r['oci_dependency_closure'])
    def test_freshness_not_established(self):
        r=v.reconcile(OUT);self.assertEqual(r['signed_expiry_missing'],3);self.assertEqual(r['freshness'],'NOT_ESTABLISHED');self.assertEqual(len(r['blockers']),6)

class Privileged(unittest.TestCase):
    def fixture(self):
        from guest_loaded_policy_observe import TOKENS
        req=v.policy_request(OUT,'1'*64);raw=json.dumps(req).encode();text='podman (enforce)\ncrun (unconfined)\n';b=dict(identity=req['expected_identity'],file_sha256=req['expected_file_sha256'],mount='25 23 0:25 / /sys/kernel/security rw - securityfs securityfs rw',profiles=text,profiles_sha256=v.sha(text.encode()));r=dict(schema='DAY04_GATE11_PRIVILEGED_LOADED_POLICY_OBSERVATION_V1',nonce=req['nonce'],request_sha256=v.sha(raw),before=b,after=dict(b),euid=0,consents_completed=list(TOKENS),loaded_policy_attested=False,kernel_confinement_verified=False,installation_authorized=False,policy_changed=False,runc_executed=False,freshness='NOT_ESTABLISHED');return raw,r
    def check(self,raw,r):return v.review_privileged(OUT,raw,json.dumps(r).encode(),v.sha(raw))
    def test_request(self):
        r=v.policy_request(OUT,'1'*64);self.assertEqual(r['source_event_sha256'],v.EVENT);self.assertFalse(r['installation_authorized'])
    def test_request_bad_nonce(self):
        with self.assertRaisesRegex(ValueError,'CHALLENGE'):v.policy_request(OUT,'bad')
    def test_review_names_not_attestation(self):
        raw,r=self.fixture();a=self.check(raw,r);self.assertEqual(a['loaded_names'],{'podman':'enforce','crun':'unconfined'});self.assertFalse(a['kernel_confinement_verified'])
    def test_replay_wrong_nonce(self):
        raw,r=self.fixture();r['nonce']='2'*64
        with self.assertRaisesRegex(ValueError,'OBSERVATION_BINDING'):self.check(raw,r)
    def test_missing_consent(self):
        raw,r=self.fixture();r['consents_completed'].pop()
        with self.assertRaisesRegex(ValueError,'OBSERVATION_BINDING'):self.check(raw,r)
    def test_wrong_uid(self):
        raw,r=self.fixture();r['euid']=1000
        with self.assertRaisesRegex(ValueError,'OBSERVATION_BINDING'):self.check(raw,r)
    def test_state_drift(self):
        raw,r=self.fixture();r['after']['profiles']='changed'
        with self.assertRaisesRegex(ValueError,'OBSERVATION_DRIFT'):self.check(raw,r)
    def test_false_attestation(self):
        raw,r=self.fixture();r['loaded_policy_attested']=True
        with self.assertRaisesRegex(ValueError,'OBSERVATION_FALSE_CLAIM'):self.check(raw,r)
    def test_install_not_admitted(self):
        raw,r=self.fixture();r['installation_authorized']=True
        with self.assertRaisesRegex(ValueError,'OBSERVATION_FALSE_CLAIM'):self.check(raw,r)
    def test_hash_mismatch(self):
        raw,r=self.fixture();r['before']['profiles_sha256']=r['after']['profiles_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'PROFILE_STREAM'):self.check(raw,r)

    def test_request_baseline_tamper(self):
        raw,r=self.fixture();req=json.loads(raw);req['expected_identity']['boot']='altered';raw=json.dumps(req).encode();r['request_sha256']=v.sha(raw)
        with self.assertRaisesRegex(ValueError,'REQUEST_SCOPE'):self.check(raw,r)

class OfflineVendor(unittest.TestCase):
    def test_wrong_approval_binding_before_consent(self):
        import sys,types
        from unittest.mock import Mock
        fake=types.SimpleNamespace(policy=lambda *a:({'fingerprint':'0'*40,'keyring_sha256':v.KEY_PIN,'network_key_sha256':v.ASC_PIN},b'fixture',b'policy'));consent=Mock()
        with patch.dict(sys.modules,{'gate11_vendor':fake}):
            with self.assertRaisesRegex(ValueError,'RETAINED_CANDIDATE_NOT_APPROVED'):v.offline_vendor('/fixture','pin','binary',{},None,consent)
        consent.assert_not_called()
    def test_consent_denial_before_bundle_read(self):
        import sys,types
        from unittest.mock import Mock
        fake=types.SimpleNamespace(policy=lambda *a:({'fingerprint':v.PRIMARY,'keyring_sha256':v.KEY_PIN,'network_key_sha256':v.ASC_PIN},b'fixture',b'policy'),f=types.SimpleNamespace(read_file=Mock()));consent=Mock(side_effect=ValueError('CONSENT_REQUIRED'))
        with patch.dict(sys.modules,{'gate11_vendor':fake}):
            with self.assertRaisesRegex(ValueError,'CONSENT_REQUIRED'):v.offline_vendor('/fixture','pin','binary',{},None,consent)
        fake.f.read_file.assert_not_called()
