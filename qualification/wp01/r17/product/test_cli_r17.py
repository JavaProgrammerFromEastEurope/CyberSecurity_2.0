"""R17 delta: installed CLI offline semantics. No scanner/service/delivery/transport body.
All targets are synthetic .invalid strings; remote urlopen is an in-memory seam.
"""
import base64,contextlib,hashlib,io,json,os,pathlib,sqlite3,stat,sys,sysconfig,unittest
from unittest.mock import patch
from urllib.parse import urlsplit,parse_qs
from urllib.error import URLError
from offline_guard import install
ROOT=pathlib.Path(os.environ['WP01_R17_SANDBOX']).resolve()
os.chdir(ROOT);KERNEL=install()
BLOCKED=[];AUDIT=[];CALLS=[];PASS=[]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def audit(event,args):
    if event.startswith(('socket.','subprocess.Popen','os.system','os.exec','os.posix_spawn')):
        BLOCKED.append(event);raise PermissionError('R17 offline boundary')
    paths=[]
    if event=='open' and len(args)==3 and type(args[2]) is int and args[2]&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND) and not isinstance(args[0],int):paths=[(args[0],None)]
    ix={'os.mkdir':((0,2),),'os.remove':((0,1),),'os.rmdir':((0,1),),'os.rename':((0,2),(1,3)),'os.link':((0,2),(1,3)),'os.symlink':((1,2),),'os.chmod':((0,2),),'os.chown':((0,3),),'os.truncate':((0,None),)}
    if event in ix:paths=[(args[i],args[j] if j is not None and j<len(args) else None) for i,j in ix[event]]
    for value,fd in paths:
        if isinstance(value,(str,bytes,os.PathLike)):
            raw=pathlib.Path(os.fsdecode(value))
            if not raw.is_absolute() and isinstance(fd,int) and fd>=0:raw=pathlib.Path(os.readlink(f'/proc/self/fd/{fd}'))/raw
            tag='open_relative_unresolved' if event=='open' and not raw.is_absolute() else event
            p=raw.resolve()
            if not p.is_relative_to(ROOT):BLOCKED.append('external:'+event);raise PermissionError('outside disposable fixture')
            AUDIT.append([tag,p.relative_to(ROOT).as_posix()])
sys.addaudithook(audit)
from cybersec import cli
from cybersec.repository import Repository
from cybersec.trust_registry import create_snapshot
from cybersec.evidence_offline import canonical
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
URL='https://r17-fixture.invalid/'
def snapshot(root):
    d={}
    for p in root.rglob('*'):
        x=p.lstat();k=p.relative_to(root).as_posix()
        if stat.S_ISLNK(x.st_mode):d[k]=['link',os.readlink(p)]
        elif stat.S_ISREG(x.st_mode):d[k]=['file',stat.S_IMODE(x.st_mode),sha(p)]
        elif stat.S_ISDIR(x.st_mode):d[k]=['dir',stat.S_IMODE(x.st_mode)]
        else:d[k]=['other',x.st_mode]
    return d
def public(k):return base64.b64encode(k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).decode()
def private(k):return base64.b64encode(k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())).decode()
def digest(x):return hashlib.sha256(x).hexdigest()
class Outcome(unittest.TextTestResult):
    def addSuccess(self,test):super().addSuccess(test);PASS.append(test._testMethodName)
class R17(unittest.TestCase):
    def setUp(self):
        for k in list(os.environ):
            if k.startswith('CYBERSEC_'):os.environ.pop(k)
        self.d=ROOT/self._testMethodName;self.d.mkdir();os.chdir(self.d)
        self.db=self.d/'state/cybersec.db';os.environ.update(CYBERSEC_HOME=str(self.db.parent),HOME=str(self.d),TMPDIR=str(self.d))
        self.addCleanup(os.chdir,ROOT)
    def call(self,*args,rc=0,mode='real-offline'):
        # Production execution entries may only be called with admission forced closed.
        if args[:2]==('job','run') or args[0]=='scanner-worker':
            self.assertEqual(os.environ.get('CYBERSEC_RUNTIME_MODE'),'production')
        if args[:2]==('api','serve'):self.assertIn('-1',args)
        if args[0]=='alert' and args[1] in ('deliver','retry','worker','worker-once'):self.assertNotIn('--confirm',args)
        o,e=io.StringIO(),io.StringIO()
        with contextlib.redirect_stdout(o),contextlib.redirect_stderr(e):
            try:r=cli.main(list(args))
            except SystemExit as exc:r=exc.code
        out,err=o.getvalue(),e.getvalue()
        leaf=' '.join(args[:2]) if args[0] in ('alert','api','artifact','evidence','finding','job','remote','report','target') else args[0]
        CALLS.append({'case':self._testMethodName,'leaf':leaf,'mode':mode,'argv':list(args),'expected_rc':rc,'actual_rc':r,'stdout_sha256':digest(out.encode()),'stderr_sha256':digest(err.encode())})
        self.assertEqual(r,rc,(args,out,err));self.assertNotIn('Traceback',err);return out,err
    def j(self,*args,rc=0,mode='real-offline'):return json.loads(self.call(*args,rc=rc,mode=mode)[0])
    def put(self,name,value):
        pathlib.Path(name).write_text(json.dumps(value));return name
    def repo(self):return Repository(self.db)
    def stable(self,fn):
        before=snapshot(self.d);x=fn();self.assertEqual(snapshot(self.d),before);return x
    def counts(self):
        with contextlib.closing(sqlite3.connect(self.db.as_uri()+'?mode=ro',uri=True)) as c:
            return c.execute('SELECT status,count(*) FROM scan_jobs GROUP BY status ORDER BY status').fetchall()
    def test_target_normalization_no_downgrade(self):
        r=self.repo();id=r.add_target(URL,True).id
        self.call('target','add','HTTPS://R17-FIXTURE.INVALID/#discard')
        rows=r.list_targets();self.assertEqual(len(rows),1);self.assertEqual(rows[0].id,id);self.assertTrue(rows[0].authorized)
        q=self.stable(lambda:self.call('target','list')[0]);self.assertIn('authorized=True',q);self.assertIn(URL,q)
    def test_target_credential_denial(self):
        self.repo();self.stable(lambda:self.call('target','add','https://fixture:placeholder@r17-fixture.invalid/',rc=2));self.assertEqual(self.repo().list_targets(),[])
    def test_job_unknown_target(self):
        self.repo();self.stable(lambda:self.call('job','create',URL,rc=2));self.assertEqual(self.counts(),[])
    def test_job_cancel_missing(self):
        self.repo();self.stable(lambda:self.call('job','cancel','999',rc=2))
    def test_job_list_cancelled_and_queued(self):
        r=self.repo();r.add_target(URL,True);j=r.create_job(URL,'demo');r.cancel_scan_job(j.id);r.create_job(URL,'demo')
        o=self.stable(lambda:self.call('job','list')[0]);self.assertIn('status=queued',o);self.assertIn('status=cancelled',o);self.assertEqual(self.counts(),[('cancelled',1),('queued',1)])
    def test_job_run_production_denial(self):
        r=self.repo();r.add_target(URL,True);j=r.create_job(URL,'demo');os.environ['CYBERSEC_RUNTIME_MODE']='production'
        with patch('cybersec.runner.AdapterRegistry.get',side_effect=AssertionError('scanner adapter reached')) as block:
            _,e=self.stable(lambda:self.call('job','run',str(j.id),rc=2,mode='admission-denial'))
            self.assertIn('BLOCKED/NO-GO',e);block.assert_not_called()
        self.assertEqual(self.counts(),[('queued',1)])
    def test_scanner_worker_production_denial(self):
        self.repo();os.environ['CYBERSEC_RUNTIME_MODE']='production'
        with patch('cybersec.repository.Repository.claim_next_scan_job',side_effect=AssertionError('claim reached')) as block:
            _,e=self.stable(lambda:self.call('scanner-worker','--worker-id','fixture','--max-jobs','1',rc=2,mode='admission-denial'))
            self.assertIn('BLOCKED/NO-GO',e);block.assert_not_called()
    def test_api_invalid_port_without_server(self):
        self.repo()
        with patch('cybersec.api.ThreadingHTTPServer',side_effect=AssertionError('server reached')) as block:
            _,e=self.stable(lambda:self.call('api','serve','--port','-1',rc=2,mode='admission-denial'))
            self.assertIn('port must',e);block.assert_not_called()
    def test_job_history_missing_and_bad_limit(self):
        self.repo();self.stable(lambda:self.call('job','history-show','999',rc=2))
        self.stable(lambda:self.call('job','history','--limit','1001','--output','never.json',rc=2));self.assertFalse(pathlib.Path('never.json').exists())
    def test_job_compare_missing(self):
        self.repo();self.stable(lambda:self.call('job','compare','--before','1','--after','2','--output','never.json',rc=2))
    def test_job_analytics_inverted_interval(self):
        self.repo();self.stable(lambda:self.call('job','analytics','--since','2026-02-02','--until','2026-01-01','--output','never.json',rc=2))
    def test_invalid_window_fresh_no_db_or_output(self):
        for command in (('job','analytics'),('report','history-html')):
            for since,until in (('2026-02-02','2026-01-01'),('','2026-01-01'),('not-a-date','2026-01-01'),('2026-01-01T04:00:00+02:00','2026-01-01T01:00:00Z')):
                self.stable(lambda:self.call(*command,'--since',since,'--until',until,'--output','never.json',rc=2))
        self.assertFalse(self.db.parent.exists())
    def test_window_actual_utc_inclusive_date_and_offset(self):
        r=self.repo();t=r.add_target(URL,True)
        a,b,c=[r.create_job(URL,'demo') for _ in range(3)]
        for before,after in ((a,b),(b,c)):
            r.save_comparison({'comparison':{'before_job':{'id':before.id},'after_job':{'id':after.id,'target_id':t.id}},'summary':{}})
        with contextlib.closing(sqlite3.connect(self.db)) as db,db:
            db.execute("UPDATE comparison_history SET created_at='2026-01-01T23:59:59.999Z' WHERE before_job_id=?",(a.id,))
            db.execute("UPDATE comparison_history SET created_at='2026-01-02T00:00:00.000Z' WHERE before_job_id=?",(b.id,))
        for start,end in (('2026-01-01','2026-01-01'),('2026-01-02T01:59:59+02:00','2026-01-02T01:59:59.999+02:00'),('2026-01-01T23:59:59.999','2026-01-01T23:59:59.999Z')):
            x=self.stable(lambda:self.j('job','analytics','--since',start,'--until',end))
            self.assertEqual(len(x['trend']),1);self.assertEqual(x['trend'][0]['before_job_id'],a.id)
        self.call('report','history-html','--since','2026-01-01','--until','2026-01-01','--output','history.html')
        doc=pathlib.Path('history.html').read_text();self.assertIn('2026-01-01T23:59:59.999Z',doc);self.assertNotIn('2026-01-02T00:00:00.000Z',doc)
    def test_finding_list_and_invalid_target(self):
        r=self.repo();self.stable(lambda:self.call('finding','list'));self.stable(lambda:self.call('finding','add',URL,'--title','missing','--type','fixture','--severity','Info',rc=2))
        r.add_target(URL,True);r.add_finding(target_url=URL,title='local fixture',severity='High',confidence='Firm',vuln_type='fixture')
        o=self.stable(lambda:self.call('finding','list')[0]);self.assertIn('local fixture',o);self.assertIn('High/Firm',o)
    def test_artifact_missing_id_all_readers(self):
        self.repo()
        for verb in ('show','validate','replay'):self.stable(lambda:self.call('artifact',verb,'999',rc=2))
    def test_artifact_import_missing_file(self):
        r=self.repo();r.add_target(URL,True);job=r.create_job(URL,'demo')
        self.stable(lambda:self.call('artifact','import',str(job.id),'not-present.json','--source-tool','fixture',rc=2))
        o=self.stable(lambda:self.call('artifact','list','--job-id',str(job.id))[0]);self.assertIn('No artifacts',o)
    def test_alert_missing_event_actions(self):
        self.repo()
        for verb in ('preview','acknowledge','suppress'):self.stable(lambda:self.call('alert',verb,'999',rc=2))
    def test_alert_event_bounds_and_missing_comparison(self):
        self.repo();self.stable(lambda:self.call('alert','events','--limit','1001',rc=2));self.stable(lambda:self.call('alert','evaluate','999',rc=2))
    def test_alert_policy_update_filtered(self):
        from cybersec.notifications import add_policy
        r=self.repo();old=add_policy(r,'fixture')
        n=self.j('alert','policy-add','fixture','--severity','Low','--event','changed')
        self.assertEqual(n['id'],old['id']);self.assertEqual(n['severities'],['Low']);self.assertEqual(n['event_types'],['changed'])
        self.assertEqual(self.stable(lambda:self.j('alert','policy-list')),[n])
        self.stable(lambda:self.call('alert','policy-add','  ',rc=2))
    def test_alert_resolved_deadletter_unknown(self):
        self.repo();self.assertFalse(self.stable(lambda:self.j('alert','resolve-dead-letter','999'))['resolved'])
        self.assertEqual(self.stable(lambda:self.j('alert','dead-letters','--all')),[])
    def test_report_nonexistent_target(self):
        self.repo()
        for kind in ('html','pdf'):
            self.stable(lambda:self.call('report',kind,'--target-id','999','--output','never.'+kind,rc=2))
    def test_history_html_invalid_interval(self):
        self.repo();self.stable(lambda:self.call('report','history-html','--since','2026-02-02','--until','2026-01-01','--output','never.html',rc=2))
    def test_fq08_publication_missing_lock(self):
        pathlib.Path('empty').mkdir();r=self.stable(lambda:self.j('fq08-publication-review','--root','empty',rc=1));self.assertEqual(r['result'],'DENIED')
    def test_fq08_review_directory_not_ledger(self):
        pathlib.Path('folder').mkdir();r=self.stable(lambda:self.j('fq08-review','--ledger','folder','--profile','canonical',rc=1));self.assertEqual(r['production'],'BLOCKED/NO-GO')
    def test_fq08_report_incompatible_font_option(self):
        _,e=self.stable(lambda:self.call('fq08-report-review','--ledger','none','--profile','canonical','--format','html','--font','not-used.ttf',rc=1))
        self.assertEqual(json.loads(e)['result'],'DENIED')
    def test_fq09_pinned_malformed_bundle(self):
        self.put('bundle.json',{'schema':'WRONG'})
        os.environ.update(CYBERSEC_FQ09_BUNDLE=str(self.d/'bundle.json'),CYBERSEC_FQ09_BUNDLE_SHA256=sha(pathlib.Path('bundle.json')),CYBERSEC_FQ09_LEDGER=str(self.d/'missing.db'))
        r=self.stable(lambda:self.j('fq09-review','--contract','r2',rc=1));self.assertEqual(r['result'],'DENIED');self.assertEqual(r['production'],'BLOCKED/NO-GO')
    # Ephemeral test-only cryptographic fixture. Never signs a release, never persists key outside sandbox.
    def key_fixture(self):
        self.reg=Ed25519PrivateKey.generate();self.signer=Ed25519PrivateKey.generate()
        pathlib.Path('registry.pub').write_text(public(self.reg));pathlib.Path('signer.pub').write_text(public(self.signer))
        self.key={'key_id':'fixture-evidence','public_key':public(self.signer),'algorithm':'Ed25519','created_at':'2025-01-01T00:00:00Z','revoked':False,'revoked_at':None}
        self.event={'id':1,'key_id':'fixture-evidence','action':'registered','actor':'fixture-only'}
    def snapshot_file(self,name,keys=None,events=None):
        return self.put(name,create_snapshot([self.key] if keys is None else keys,[self.event] if events is None else events,private(self.reg),'fixture-registry'))
    def bundle(self,name):
        s={'synthetic':True};c={'format':'cybersec-policy-evidence-bundle','schema_version':1,'manifest':{'created_at':'2025-02-01T00:00:00Z','evidence_sha256':digest(canonical(s))},'evidence':{'snapshot':s}}
        pin=digest(canonical(c));c['manifest']['bundle_sha256']=pin;c['signature']={'algorithm':'Ed25519','key_id':'fixture-evidence','value':base64.b64encode(self.signer.sign(pin.encode('ascii'))).decode()}
        return self.put(name,c)
    def test_snapshot_export_wrong_registered_key(self):
        self.key_fixture();r=self.repo();r.register_risk_policy_evidence_signing_key('fixture-registry',public(self.reg))
        pathlib.Path('signing.key').write_text(private(self.signer))
        self.stable(lambda:self.call('evidence','trust-snapshot-export','--signing-key','signing.key','--key-id','fixture-registry','--output','never.json',rc=2))
    def test_snapshot_export_registered_and_verify_external_key(self):
        self.key_fixture();r=self.repo();r.register_risk_policy_evidence_signing_key('fixture-registry',public(self.reg));r.register_risk_policy_evidence_signing_key('fixture-evidence',public(self.signer))
        secret=private(self.reg);pathlib.Path('signing.key').write_text(secret)
        summary=self.j('evidence','trust-snapshot-export','--signing-key','signing.key','--key-id','fixture-registry','--output','registry.json','--actor','fixture-only')
        self.assertEqual(summary['key_count'],2);self.assertFalse(summary['private_key_exported']);self.assertNotIn(secret,pathlib.Path('registry.json').read_text())
        good=self.stable(lambda:self.j('evidence','trust-snapshot-verify','registry.json','--public-key','registry.pub'))
        self.assertTrue(good['verification']['valid']);self.assertEqual(len(good['audit_events']),2)
        bad=self.stable(lambda:self.j('evidence','trust-snapshot-verify','registry.json','--public-key','signer.pub',rc=1));self.assertFalse(bad['verification']['signature_valid'])
    def test_audit_portable_revoke_before_and_after_signing(self):
        self.key_fixture();self.bundle('bundle.json')
        for revoked,rc in (('2025-01-15T00:00:00Z',1),('2025-03-01T00:00:00Z',0)):
            self.snapshot_file('registry.json',[dict(self.key,revoked=True,revoked_at=revoked)])
            x=self.stable(lambda:self.j('evidence','audit-portable','--evidence-bundle','bundle.json','--trust-snapshot','registry.json','--registry-public-key','registry.pub',rc=rc))
            self.assertEqual(x['signer_trust']['active_at_signing'],rc==0);self.assertTrue(x['evidence_verification']['signature_valid'])
        self.assertFalse(self.db.parent.exists())
    def test_trust_diff_monotonic_and_missing_events(self):
        self.key_fixture();self.snapshot_file('old.json');self.snapshot_file('new.json',[dict(self.key,revoked=True,revoked_at='2025-03-01T00:00:00Z')],[self.event,dict(self.event,id=2,action='revoked')])
        args=('evidence','trust-diff','--previous-snapshot','old.json','--current-snapshot','new.json','--registry-public-key','registry.pub')
        x=self.j(*args,'--output','diff.json');self.assertTrue(x['audit_history_monotonic']);self.assertEqual(x['changes'][0]['change'],'revoked');self.assertEqual(json.loads(pathlib.Path('diff.json').read_text()),x)
        self.snapshot_file('new.json',events=[]);x=self.stable(lambda:self.j(*args,rc=1));self.assertFalse(x['audit_history_monotonic'])
    def test_revalidate_trust_lost_and_restored(self):
        self.key_fixture();pathlib.Path('bundles').mkdir();self.bundle('bundles/a.json');self.snapshot_file('registry.json')
        args=('evidence','revalidate','--evidence-dir','bundles','--trust-snapshot','registry.json','--registry-public-key','registry.pub')
        x=self.j(*args,'--output','before.json');self.assertEqual(x['valid_count'],1);self.assertEqual(x['results'][0]['transition'],'new')
        self.snapshot_file('registry.json',[dict(self.key,revoked=True,revoked_at='2025-01-15T00:00:00Z')])
        x=self.j(*args,'--previous-report','before.json','--output','during.json',rc=1);self.assertEqual(x['results'][0]['transition'],'trust_lost')
        self.snapshot_file('registry.json')
        x=self.stable(lambda:self.j(*args,'--previous-report','during.json'));self.assertEqual(x['results'][0]['transition'],'trust_restored');self.assertFalse(self.db.parent.exists())
    def test_revalidate_invalid_json_entry(self):
        self.key_fixture();pathlib.Path('bundles').mkdir();pathlib.Path('bundles/bad.json').write_text('{');self.snapshot_file('registry.json')
        x=self.stable(lambda:self.j('evidence','revalidate','--evidence-dir','bundles','--trust-snapshot','registry.json','--registry-public-key','registry.pub',rc=1))
        self.assertEqual(x['invalid_count'],1);self.assertEqual(x['results'][0]['transition'],'validation_error')
    def test_verify_offline_explicit_wrong_key(self):
        self.key_fixture();self.bundle('bundle.json');x=self.stable(lambda:self.j('evidence','verify-offline','bundle.json','--public-key','registry.pub',rc=1));self.assertFalse(x['signature_valid']);self.assertTrue(x['bundle_integrity_valid'])
    def remote(self,args,method,path,query,body,response,rc=0,attempts=1):
        os.environ.update(CYBERSEC_API_TOKEN='synthetic-r17-only-token',CYBERSEC_API_RETRIES='2',CYBERSEC_API_RETRY_BACKOFF='0')
        calls=[]
        def transport(req,timeout):
            calls.append(req);u=urlsplit(req.full_url);self.assertEqual((u.scheme,u.netloc,u.path),('http','127.0.0.1:8765',path))
            self.assertEqual(req.get_method(),method);self.assertEqual(parse_qs(u.query),query)
            self.assertEqual(json.loads(req.data) if req.data else None,body)
            self.assertEqual(req.get_header('Authorization'),'Bearer synthetic-r17-only-token')
            if isinstance(response,BaseException):raise response
            return io.BytesIO(response)
        with patch('cybersec.api_client.urlopen',side_effect=transport):
            out,err=self.stable(lambda:self.call('remote',*args,rc=rc,mode='in-memory-transport'))
        self.assertEqual(len(calls),attempts);self.assertFalse(self.db.parent.exists())
        return (json.loads(out) if rc==0 else err)
    def test_remote_health_wire_and_retry(self):
        self.assertEqual(self.remote(('health',),'GET','/health',{},None,b'{"status":"healthy"}'),{'status':'healthy'})
        self.assertIn('timed out',self.remote(('health',),'GET','/health',{},None,TimeoutError(),rc=2,attempts=3))
    def test_remote_queue_wire_and_malformed(self):
        self.assertEqual(self.remote(('queue',),'GET','/api/v1/queue',{},None,b'{"due_pending":2}'),{'due_pending':2})
        self.assertIn('invalid JSON',self.remote(('queue',),'GET','/api/v1/queue',{},None,b'{',rc=2))
    def test_remote_targets_wire_and_bad_page(self):
        d={'items':[{'id':7}],'total':3,'limit':2,'offset':1}
        a=('targets','--limit','2','--offset','1');q={'limit':['2'],'offset':['1']}
        self.assertEqual(self.remote(a,'GET','/api/v1/targets',q,None,json.dumps(d).encode()),d)
        self.assertIn('pagination schema',self.remote(a,'GET','/api/v1/targets',q,None,b'{"items":"wrong"}',rc=2))
    def test_remote_jobs_wire_and_nonobject(self):
        a=('jobs','--status','queued','--tool','demo','--limit','3','--offset','2')
        q={'status':['queued'],'tool':['demo'],'limit':['3'],'offset':['2']};d={'items':[],'total':0,'limit':3,'offset':2}
        self.assertEqual(self.remote(a,'GET','/api/v1/jobs',q,None,json.dumps(d).encode()),d)
        self.assertIn('JSON object',self.remote(a,'GET','/api/v1/jobs',q,None,b'[]',rc=2))
    def test_remote_findings_wire_and_response_bound(self):
        a=('findings','--severity','High','--source-tool','fixture label','--limit','4','--offset','5')
        q={'severity':['High'],'source_tool':['fixture label'],'limit':['4'],'offset':['5']}
        d={'items':[{'id':1}],'total':6,'limit':4,'offset':5}
        self.assertEqual(self.remote(a,'GET','/api/v1/findings',q,None,json.dumps(d).encode()),d)
        self.assertIn('exceeded 1 MiB',self.remote(a,'GET','/api/v1/findings',q,None,b' '*1048577,rc=2))
    def test_remote_target_mutation_wire_and_no_replay(self):
        a=('target-add',URL,'--confirm-authorized');body={'url':URL,'authorized':True}
        self.assertEqual(self.remote(a,'POST','/api/v1/targets',{},body,b'{"id":7}'),{'id':7})
        self.assertIn('timed out',self.remote(a,'POST','/api/v1/targets',{},body,TimeoutError(),rc=2,attempts=1))
    def test_remote_job_mutation_wire_and_no_replay(self):
        a=('job-create',URL,'--tool','demo','--confirm-authorized');body={'target_url':URL,'tool':'demo'}
        self.assertEqual(self.remote(a,'POST','/api/v1/jobs',{},body,b'{"status":"queued"}'),{'status':'queued'})
        self.assertIn('Could not reach',self.remote(a,'POST','/api/v1/jobs',{},body,URLError('synthetic refusal'),rc=2,attempts=1))
    def test_remote_missing_consent_no_transport(self):
        os.environ['CYBERSEC_API_TOKEN']='synthetic-r17-only-token'
        with patch('cybersec.api_client.urlopen',side_effect=AssertionError('transport reached')) as mock:
            for v in ('target-add','job-create'):
                self.stable(lambda:self.call('remote',v,URL,rc=2,mode='admission-denial'))
            mock.assert_not_called()
    def test_remote_missing_token_no_transport(self):
        with patch('cybersec.api_client.urlopen',side_effect=AssertionError('transport reached')) as mock:
            # One representative entry; shared config already covered in R13.
            _,err=self.stable(lambda:self.call('remote','queue',rc=2,mode='admission-denial'));self.assertIn('CYBERSEC_API_TOKEN',err);mock.assert_not_called()
if __name__=='__main__':
    site=pathlib.Path(sysconfig.get_path('purelib')).resolve()
    assert sys.prefix!=sys.base_prefix and pathlib.Path(cli.__file__).resolve().is_relative_to(site)
    before=snapshot(site/'cybersec');sentinel=ROOT.parent/'sentinel.txt';pin=sha(sentinel)
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(R17)
    out=unittest.TextTestRunner(verbosity=2,resultclass=Outcome).run(suite)
    data={'tests':out.testsRun,'failures':len(out.failures),'errors':len(out.errors),'skipped':len(out.skipped),'success':out.wasSuccessful(),'passed_cases':PASS,'calls':CALLS,'kernel':KERNEL,'blocked_events':BLOCKED,'audit_events':len(AUDIT),'installed_payload_unchanged':before==snapshot(site/'cybersec'),'outside_sentinel_unchanged':pin==sha(sentinel),'scans':0,'network_transport':0,'live_service_starts':0,'scope':'New R17 offline delta; mocked transport, production entry denials, ephemeral fixture signatures; no independent attestation or whole OS write audit.'}
    (ROOT/'result.json').write_text(json.dumps(data,indent=2))
    sys.exit(0 if out.wasSuccessful() and not BLOCKED and not out.skipped and data['installed_payload_unchanged'] and data['outside_sentinel_unchanged'] else 1)
