"""Offline R13 contracts; synthetic keys only, no scans or network."""
from test_contracts_r9 import *
from cybersec import evidence_offline as e, revalidation_history as h
from cybersec.api_client import APIClientSettings, CyberSecAPIClient, client_from_env
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import base64

class R13Contracts(Contracts):
    def file(self,name,raw):
        p=self.home/name
        p.write_bytes(raw if isinstance(raw,bytes) else raw.encode())
        return p
    def jsonfile(self,name,obj):
        return self.file(name,json.dumps(obj,ensure_ascii=False))
    def b64(self,raw):return base64.b64encode(raw).decode()
    def sha(self,obj):return hashlib.sha256(e.canonical(obj)).hexdigest()
    def key(self):
        k=Ed25519PrivateKey.generate()
        return k,self.file('public.txt',self.b64(k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)))
    def bundle(self,k=None):
        snapshot={'fixture':'локальный'}
        obj={'format':'cybersec-policy-evidence-bundle','schema_version':1,'manifest':{'evidence_sha256':self.sha(snapshot)},'evidence':{'snapshot':snapshot}}
        pin=self.sha(obj);obj['manifest']['bundle_sha256']=pin
        obj['signature']={'algorithm':'Ed25519' if k else 'none','value':self.b64(k.sign(pin.encode())) if k else None,'key_id':'synthetic'}
        return obj
    def checkpoint(self,k,count,head):
        obj={'format':'cybersec-custody-checkpoint','schema_version':1,'checkpoint_id':'fixture','event_count':count,'head_hash':head,'key_id':'synthetic','algorithm':'Ed25519','created_by':'fixture','created_at':'2026-01-01T00:00:00Z'}
        obj['signature_b64']=self.b64(k.sign(e.canonical(obj)));return obj
    def event(self):
        obj={'event_type':'fixture','actor':'fixture','evidence_id':1,'evaluation_id':None,'bundle_sha256':'a'*64,'details':{},'previous_hash':None,'created_at':'2026-01-01T00:00:00Z'}
        obj['event_hash']=self.sha(obj);return obj
    def readonly(self,*args,rc=0):
        before=tree(self.home);n=len(audit_events)
        out=self.cli(*args,rc=rc)
        self.assertEqual(tree(self.home),before)
        self.assertEqual(audit_events[n:],[],'read-only command emitted write intent')
        self.assertFalse(self.db.parent.exists())
        return out
    def test_signed_unicode_bundle(self):
        k,p=self.key();f=self.jsonfile('bundle.json',self.bundle(k))
        self.assertTrue(json.loads(self.readonly('evidence','verify-offline',str(f),'--public-key',str(p)))['signature_valid'])
    def test_unsigned_explicit_key_denied(self):
        _,p=self.key();f=self.jsonfile('bundle.json',self.bundle())
        self.assertFalse(json.loads(self.readonly('evidence','verify-offline',str(f),'--public-key',str(p),rc=1))['valid'])
    def test_unsigned_plain_integrity(self):
        f=self.jsonfile('bundle.json',self.bundle())
        r=json.loads(self.readonly('evidence','verify-offline',str(f)));self.assertTrue(r['valid']);self.assertIsNone(r['signature_valid'])
    def test_duplicate_bundle_field(self):
        f=self.file('bundle.json',json.dumps(self.bundle()).replace('"schema_version": 1','"schema_version": 2, "schema_version": 1',1))
        self.readonly('evidence','verify-offline',str(f),rc=2)
    def test_duplicate_nested_bundle_field(self):
        f=self.file('bundle.json',json.dumps(self.bundle()).replace('"fixture":','"fixture":"ambiguous", "fixture":',1))
        self.readonly('evidence','verify-offline',str(f),rc=2)
    def test_nonfinite_json_constants(self):
        for v in ('NaN','Infinity','-Infinity','1e9999'):
            with self.subTest(v=v):
                f=self.file('bundle.json',json.dumps(self.bundle()).replace('"fixture":','"x":'+v+', "fixture":',1))
                self.readonly('evidence','verify-offline',str(f),rc=2)
    def test_schema_boolean_denied(self):
        b=self.bundle();b['schema_version']=True;f=self.jsonfile('bundle.json',b)
        self.readonly('evidence','verify-offline',str(f),rc=2)
    def test_unicode_digest_denied_without_crash(self):
        b=self.bundle();b['manifest']['bundle_sha256']='é'*64;f=self.jsonfile('bundle.json',b)
        self.assertFalse(json.loads(self.readonly('evidence','verify-offline',str(f),rc=1))['valid'])
    def test_symlink_evidence_leaf_denied(self):
        f=self.jsonfile('bundle.json',self.bundle());p=self.home/'alias.json';p.symlink_to(f)
        self.readonly('evidence','verify-offline',str(p),rc=2)
    def test_checkpoint_prefix_valid(self):
        k,p=self.key();v=self.event();f=self.jsonfile('cp.json',self.checkpoint(k,1,v['event_hash']));events=self.jsonfile('events.json',[v])
        r=json.loads(self.readonly('evidence','verify-offline',str(f),'--public-key',str(p),'--custody-events',str(events)))
        self.assertTrue(r['chain_prefix_valid']);self.assertEqual(r['checked_events'],1)
    def test_checkpoint_bool_count_denied(self):
        k,p=self.key();f=self.jsonfile('cp.json',self.checkpoint(k,True,'a'*64))
        self.readonly('evidence','verify-offline',str(f),'--public-key',str(p),rc=2)
    def test_checkpoint_fractional_count_denied(self):
        k,p=self.key();f=self.jsonfile('cp.json',self.checkpoint(k,1.5,'a'*64))
        self.readonly('evidence','verify-offline',str(f),'--public-key',str(p),rc=2)
    def test_checkpoint_string_count_denied(self):
        k,p=self.key();f=self.jsonfile('cp.json',self.checkpoint(k,'1','a'*64))
        self.readonly('evidence','verify-offline',str(f),'--public-key',str(p),rc=2)
    def test_checkpoint_invalid_empty_head_denied(self):
        k,p=self.key();f=self.jsonfile('cp.json',self.checkpoint(k,0,'a'*64))
        self.readonly('evidence','verify-offline',str(f),'--public-key',str(p),rc=2)
    def test_checkpoint_zero_valid(self):
        k,p=self.key();f=self.jsonfile('cp.json',self.checkpoint(k,0,None));events=self.jsonfile('events.json',[])
        self.assertTrue(json.loads(self.readonly('evidence','verify-offline',str(f),'--public-key',str(p),'--custody-events',str(events)))['chain_prefix_valid'])
    def test_bad_event_shape_denied(self):
        k,p=self.key();f=self.jsonfile('cp.json',self.checkpoint(k,1,'a'*64));events=self.jsonfile('events.json',[None])
        self.assertFalse(json.loads(self.readonly('evidence','verify-offline',str(f),'--public-key',str(p),'--custody-events',str(events),rc=1))['valid'])
    def test_duplicate_event_details_json_denied(self):
        k,p=self.key();v=self.event();v.pop('event_hash');v['details']={'a':2};v['event_hash']=self.sha(v);v.pop('details');v['details_json']='{"a":1,"a":2}'
        f=self.jsonfile('cp.json',self.checkpoint(k,1,v['event_hash']));events=self.jsonfile('events.json',[v])
        self.assertFalse(json.loads(self.readonly('evidence','verify-offline',str(f),'--public-key',str(p),'--custody-events',str(events),rc=1))['valid'])
    def test_failed_custody_event_preserved(self):
        k,p=self.key();v=self.event();v.pop('event_hash')
        v.update(event_type='bundle_verification_failed',bundle_sha256='invalid-digest',details={'valid':False})
        v['event_hash']=self.sha(v)
        f=self.jsonfile('cp.json',self.checkpoint(k,1,v['event_hash']));events=self.jsonfile('events.json',[v])
        result=json.loads(self.readonly('evidence','verify-offline',str(f),'--public-key',str(p),'--custody-events',str(events)))
        self.assertTrue(result['chain_prefix_valid']);self.assertEqual(result['checked_events'],1)
    def report(self):
        return self.jsonfile('report.json',{'report_type':'continuous-evidence-revalidation','generated_at':'2026-01-01T00:00:00Z','fixture':'локальный'})
    def history(self):
        report=self.report();p=self.home/'history.jsonl'
        for _ in range(2):self.cli('evidence','history-append','--report',str(report),'--history',str(p))
        return p
    def package(self):
        p=self.history();out=self.home/'package.json'
        self.cli('evidence','history-export','--history',str(p),'--output',str(out));return p,out
    def test_history_two_entry_chain(self):
        p=self.history();r=json.loads(self.readonly('evidence','history-verify','--history',str(p)))
        self.assertEqual(r['entries_checked'],2);self.assertTrue(r['valid'])
    def test_package_verify_no_write_even_temporary(self):
        _,p=self.package();r=json.loads(self.readonly('evidence','history-package-verify',str(p)))
        self.assertTrue(r['valid'])
    def test_history_duplicate_sequence_denied(self):
        p=self.history();raw=p.read_text();p.write_text(raw.replace('"sequence":1','"sequence":2,"sequence":1',1))
        self.assertFalse(json.loads(self.readonly('evidence','history-verify','--history',str(p),rc=1))['valid'])
    def test_history_boolean_sequence_denied(self):
        p=self.history();entry=json.loads(p.read_text().splitlines()[0]);entry['sequence']=True;entry.pop('entry_sha256');entry['entry_sha256']=hashlib.sha256(h.canonical(entry)).hexdigest();p.write_bytes(h.canonical(entry)+b'\n')
        self.readonly('evidence','history-verify','--history',str(p),rc=1)
    def test_history_export_invalid_no_output(self):
        p=self.file('history.jsonl','{}\n');out=self.home/'new'/'package.json'
        self.readonly('evidence','history-export','--history',str(p),'--output',str(out),rc=1);self.assertFalse(out.parent.exists())
    def test_history_append_invalid_no_output(self):
        p=self.file('history.jsonl','{}\n');report=self.report()
        self.readonly('evidence','history-append','--history',str(p),'--report',str(report),rc=2)
    def test_package_false_claim_denied(self):
        _,p=self.package();b=json.loads(p.read_text());b['verification']['entries_checked']=999;p.write_text(json.dumps(b))
        self.readonly('evidence','history-package-verify',str(p),rc=1)
    def test_package_wrong_schema_denied(self):
        _,p=self.package();b=json.loads(p.read_text());b['schema_version']=2;p.write_text(json.dumps(b))
        self.readonly('evidence','history-package-verify',str(p),rc=1)
    def test_package_changed_history_digest(self):
        _,p=self.package();b=json.loads(p.read_text());b['history_sha256']='0'*64;p.write_text(json.dumps(b))
        self.readonly('evidence','history-package-verify',str(p),rc=1)
    def test_history_library_output_alias_denied(self):
        p=self.history();before=p.read_bytes()
        with self.assertRaises(ValueError):h.export_audit_package(p,p)
        self.assertEqual(p.read_bytes(),before)
    def test_history_report_duplicate_denied(self):
        p=self.home/'fresh.jsonl';r=self.file('report.json','{"report_type":"wrong","report_type":"continuous-evidence-revalidation","generated_at":"x"}')
        self.readonly('evidence','history-append','--history',str(p),'--report',str(r),rc=2)
    def test_api_default_without_ambient(self):
        os.environ['CYBERSEC_API_TIMEOUT']='wrong'
        a=APIClientSettings.from_env({});self.assertEqual((a.base_url,a.timeout,a.retries,a.retry_backoff),('http://127.0.0.1:8765',3,2,.15))
        os.environ.pop('CYBERSEC_API_TIMEOUT')
    def test_api_valid_composition(self):
        env={'CYBERSEC_API_URL':'http://[::1]:8443/','CYBERSEC_API_TOKEN':'synthetic-token','CYBERSEC_API_TIMEOUT':'1.2','CYBERSEC_API_RETRIES':'5','CYBERSEC_API_RETRY_BACKOFF':'0'}
        c=client_from_env(env);self.assertEqual((c.base_url,c.timeout,c.retries,c.retry_backoff),('http://[::1]:8443',1.2,5,0))
    def test_api_reject_url_control(self):
        for url in ('http://127.0.0.1\n:8765',' http://127.0.0.1','http://127.0.0.1\t/','http://127.0.0.1?','http://127.0.0.1#','http://@127.0.0.1','http://127.0.0.1:'):
            with self.subTest(url=url),self.assertRaises(ValueError):APIClientSettings.from_env({'CYBERSEC_API_URL':url})
    def test_api_invalid_token(self):
        for token in ('x\r\ny',' trailing ','bad token','é','\x00bad'):
            with self.subTest(token=repr(token)),self.assertRaises(ValueError):client_from_env({'CYBERSEC_API_TOKEN':token})
    def test_api_direct_numeric_types(self):
        for val in (dict(retries=True),dict(retries=1.5),dict(timeout=True),dict(retry_backoff=False)):
            with self.subTest(val=val),self.assertRaises(ValueError):CyberSecAPIClient(token='fixture',**val)
    def test_api_invalid_config_and_token_no_db(self):
        for k,v in (('CYBERSEC_API_RETRIES','-1'),('CYBERSEC_API_RETRIES','6'),('CYBERSEC_API_TIMEOUT','nan'),('CYBERSEC_API_RETRY_BACKOFF','inf')):
            with self.subTest(k=k,v=v),self.assertRaises(ValueError):client_from_env({'CYBERSEC_API_TOKEN':'fixture',k:v})
        self.assertFalse(self.db.parent.exists())
    def test_regular_input_bound_and_fifo(self):
        p=self.file('small.txt',b'12345')
        with self.assertRaises(ValueError):e.read_regular(p,4)
        self.assertEqual(e.read_regular(p,5),b'12345')
        fifo=self.home/'fifo';os.mkfifo(fifo)
        with self.assertRaises(ValueError):e.read_regular(fifo,5)
    def test_existing_signed_bundle_compatibility(self):
        # New equivalent signed/tampered case; exact R11 case runs in compatibility suite.
        k,p=self.key();b=self.bundle(k);f=self.jsonfile('bundle.json',b)
        self.assertTrue(json.loads(self.readonly('evidence','verify-offline',str(f),'--public-key',str(p)))['valid'])
        b['evidence']['snapshot']['fixture']='tamper';f.write_text(json.dumps(b))
        self.assertFalse(json.loads(self.readonly('evidence','verify-offline',str(f),'--public-key',str(p),rc=1))['valid'])

if __name__=='__main__':
    tests=[name for name in R13Contracts.__dict__ if name.startswith('test_')]
    site=pathlib.Path(sysconfig.get_path('purelib')).resolve()
    assert sys.prefix!=sys.base_prefix and pathlib.Path(cli.__file__).resolve().is_relative_to(site)
    before=tree(site/'cybersec');sentinel=ROOT.parent/'sentinel.txt';pin=digest(sentinel)
    r=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(R13Contracts(n) for n in tests))
    data={'tests':r.testsRun,'failures':len(r.failures),'errors':len(r.errors),'skipped':len(r.skipped),'success':r.wasSuccessful(),'kernel':KERNEL,'blocked_events':blocked,'audit_events':audit_events,'installed_payload_unchanged':before==tree(site/'cybersec'),'outside_sentinel_unchanged':pin==digest(sentinel),'scans':0,'scope':'R13 offline evidence, history, API configuration; no attestation'}
    (ROOT/'result.json').write_text(json.dumps(data,indent=2))
    sys.exit(0 if r.wasSuccessful() and not blocked and not r.skipped and data['installed_payload_unchanged'] and data['outside_sentinel_unchanged'] else 1)
