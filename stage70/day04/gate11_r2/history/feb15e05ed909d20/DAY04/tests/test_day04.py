import datetime as dt, json, os, tempfile, unittest, zipfile, io, subprocess, sys
from pathlib import Path
import day04 as d

NOW=dt.datetime(2026,11,28,16,30,tzinfo=dt.timezone.utc)
def policy():
    return dict(schema='stage70-day04-policy-v1',mode='LAB_ONLY',target=d.TARGET,pid_budget=384,active_scan_requested=True,max_duration_seconds=60,max_requests=100,max_concurrency=1,approval_id='TEST',requested_by='operator',reviewed_by='reviewer',issued_at='2026-11-28T16:25:00Z',expires_at='2026-11-28T16:35:00Z',baseline_sha256=d.PINS['SOURCE_LT10MB'])
def observation():
    return dict(target=d.TARGET,response_status=200,response_headers={'Server':'nginx','X-Powered-By':'PHP','Set-Cookie':'SECRET'},artifact_sha256='a'*64)
class Policy(unittest.TestCase):
    def test_valid_draft_never_admits(self):
        a=d.validate_policy(policy(),NOW);self.assertFalse(a['execution_allowed']);self.assertFalse(a['identity_verified'])
    def test_external(self):
        for url in ('https://example.test/','http://day03-target:8081/','http://day03-target:8080/a','http://day03-target:8080@other.test/'):
            with self.subTest(url=url),self.assertRaises(ValueError):d.validate_policy(dict(policy(),target=url),NOW)
    def test_bad_pid(self):
        for p in (256,320,512,True,'384',384.0):
            with self.subTest(p=p),self.assertRaises(ValueError):d.validate_policy(dict(policy(),pid_budget=p),NOW)
    def test_explicit(self):
        with self.assertRaises(ValueError):d.validate_policy(dict(policy(),active_scan_requested=False),NOW)
    def test_no_production(self):
        with self.assertRaises(ValueError):d.validate_policy(dict(policy(),mode='PRODUCTION'),NOW)
    def test_limits(self):
        for k,v in [('max_requests',101),('max_duration_seconds',61),('max_concurrency',2),('max_requests',True),('max_requests',0)]:
            with self.subTest(k=k,v=v),self.assertRaises(ValueError):d.validate_policy(dict(policy(),**{k:v}),NOW)
    def test_separation(self):
        with self.assertRaises(ValueError):d.validate_policy(dict(policy(),reviewed_by='OPERATOR'),NOW)
    def test_expiry(self):
        with self.assertRaises(ValueError):d.validate_policy(policy(),NOW+dt.timedelta(minutes=6))
    def test_future(self):
        with self.assertRaises(ValueError):d.validate_policy(policy(),NOW-dt.timedelta(minutes=6))
    def test_expiry_max(self):
        with self.assertRaises(ValueError):d.validate_policy(dict(policy(),expires_at='2026-11-28T17:00:00Z'),NOW)
    def test_wrong_base(self):
        with self.assertRaises(ValueError):d.validate_policy(dict(policy(),baseline_sha256='b'*64),NOW)
    def test_extra_field(self):
        with self.assertRaises(ValueError):d.validate_policy(dict(policy(),skip_gate=True),NOW)
class Fingerprint(unittest.TestCase):
    def test_hints_redacted(self):
        a=d.fingerprint(observation());self.assertEqual({x['technology'] for x in a['technology_hints']},{'nginx','php'});self.assertNotIn('SECRET',json.dumps(a))
    def test_unknown(self):self.assertEqual(d.fingerprint(dict(observation(),response_headers={}))['technology_hints'],[])
    def test_scope(self):
        with self.assertRaises(ValueError):d.fingerprint(dict(observation(),target='http://external.test/'))
    def test_status(self):
        for s in (302,404,True,'200'):
            with self.subTest(s=s),self.assertRaises(ValueError):d.fingerprint(dict(observation(),response_status=s))
    def test_duplicate(self):
        with self.assertRaises(ValueError):d.fingerprint(dict(observation(),response_headers={'Server':'nginx','server':'apache'}))
    def test_crlf(self):
        with self.assertRaises(ValueError):d.fingerprint(dict(observation(),response_headers={'Server':'nginx\r\nsecret'}))
    def test_invalid_provenance(self):
        with self.assertRaises(ValueError):d.fingerprint(dict(observation(),artifact_sha256='fake'))
    def test_no_substring(self):self.assertEqual(d.fingerprint(dict(observation(),response_headers={'Server':'notnginx'}))['technology_hints'],[])
class Inventory(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.raw=b'# synthetic inert fixture, NOT a runnable Nuclei template\n';(self.root/'fixture.yaml').write_bytes(self.raw)
        self.entry={'id':'fixture','file':'fixture.yaml','sha256':d.sha(self.raw),'technology':'nginx'}
    def check(self,entries=None,pin=None):
        raw=json.dumps({'schema':'stage70-day04-template-inventory-v1','templates':[self.entry] if entries is None else entries}).encode();return d.verify_template_inventory(self.root,raw,pin or d.sha(raw))
    def test_match(self):
        a=self.check();self.assertFalse(a['execution_allowed']);self.assertEqual(d.select_candidates(a,d.fingerprint(observation()))['candidate_ids'],['fixture'])
    def test_no_hint(self):self.assertEqual(d.select_candidates(self.check(),d.fingerprint(dict(observation(),response_headers={})))['candidate_ids'],[])
    def test_wrong_manifest_pin(self):
        with self.assertRaises(ValueError):self.check(pin='b'*64)
    def test_modified_bytes(self):
        (self.root/'fixture.yaml').write_bytes(b'changed')
        with self.assertRaises(ValueError):self.check()
    def test_traversal(self):
        with self.assertRaises(ValueError):self.check([dict(self.entry,file='../fixture.yaml')])
    def test_duplicate(self):
        with self.assertRaises(ValueError):self.check([self.entry,self.entry])
    def test_extra(self):
        (self.root/'other.yaml').write_bytes(b'not pinned')
        with self.assertRaises(ValueError):self.check()
    def test_symlink(self):
        (self.root/'fixture.yaml').unlink();(self.root/'fixture.yaml').symlink_to('/dev/null')
        with self.assertRaises(OSError):self.check()
    def test_wrong_tech(self):
        with self.assertRaises(ValueError):self.check([dict(self.entry,technology='unknown')])
class Provenance(unittest.TestCase):
    def test_exact_baseline(self):
        b=d.verify_baseline(d.ROOT.parent);self.assertEqual(b['pid_peak'],283);self.assertEqual(b['validator']['message_ids_verified'],3);self.assertEqual(b['matrix']['missing'],11);self.assertEqual(b['technology']['technology_hints'],[]);self.assertEqual(d.acceptance(b)['lab_admission'],'BLOCKED')
    def test_forged_complete_matrix_not_admission(self):
        b={'matrix':{'verified':12,'required':12,'missing':0}};self.assertEqual(d.acceptance(b)['lab_admission'],'BLOCKED')
    def test_duplicate_json(self):
        with self.assertRaises(ValueError):d.json_strict(b'{"a":1,"a":2}')
    def test_nan_json(self):
        with self.assertRaises(ValueError):d.json_strict(b'{"x":NaN}')
    def test_zip_path(self):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,'w') as z:z.writestr('../bad','bad')
        with self.assertRaises(ValueError):d.checked_zip(buf.getvalue())
    def test_missing_base(self):
        with tempfile.TemporaryDirectory() as td,self.assertRaises(OSError):d.verify_inputs(td)
    def test_modified_base(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td)/(d.BASE+'_SOURCE_LT10MB.zip')).write_bytes(b'wrong')
            with self.assertRaises(ValueError):d.verify_inputs(td)
class CLI(unittest.TestCase):
    def run_mode(self,mode):
        return subprocess.run([sys.executable,'-B','-W','error::ResourceWarning','-W','error::DeprecationWarning',str(d.ROOT/'day04.py'),'--mode',mode],capture_output=True,stdin=subprocess.DEVNULL,timeout=30)
    def test_lab_blocked(self):
        cp=self.run_mode('day04-lab');self.assertEqual(cp.returncode,4);a=json.loads(cp.stdout)['acceptance'];self.assertEqual(a['active_scan'],'NOT_RUN');self.assertEqual(a['nuclei'],'NOT_RUN')
    def test_utm_no_tty(self):
        cp=self.run_mode('utm-audit');self.assertEqual(cp.returncode,4);self.assertIn(b'UTM_MAC_TTY_REQUIRED',cp.stderr)
    def test_policy_review_no_permission(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'policy.json';a=policy();now=dt.datetime.now(dt.timezone.utc).replace(microsecond=0);a.update(issued_at=(now-dt.timedelta(seconds=5)).strftime('%Y-%m-%dT%H:%M:%SZ'),expires_at=(now+dt.timedelta(minutes=3)).strftime('%Y-%m-%dT%H:%M:%SZ'));p.write_text(json.dumps(a))
            cp=subprocess.run([sys.executable,'-B',str(d.ROOT/'day04.py'),'--mode','policy-review','--input',str(p)],capture_output=True,timeout=15);self.assertEqual(cp.returncode,0);self.assertFalse(json.loads(cp.stdout)['execution_allowed'])
if __name__=='__main__':unittest.main()
