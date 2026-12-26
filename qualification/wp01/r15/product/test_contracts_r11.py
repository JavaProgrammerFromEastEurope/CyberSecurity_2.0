"""New offline configuration/queue contracts. No scans, no delivery or service starts."""
from test_contracts_r9 import *
from test_contracts_r9 import Contracts as Fixtures
import logging,base64,time
from cybersec.logging_setup import configure_logging
from cybersec.delivery_queue import finish_claim
from cybersec.repository import Repository
from cybersec.evidence_offline import canonical
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
LOG_KEYS=('CYBERSEC_LOG_FILE','CYBERSEC_LOG_MAX_BYTES','CYBERSEC_LOG_BACKUPS','CYBERSEC_WEBHOOK_URL','CYBERSEC_WEBHOOK_ALLOWED_HOSTS')
def reset_logger():
    logger=logging.getLogger('cybersec')
    for h in list(logger.handlers):
        logger.removeHandler(h);h.close()
    if hasattr(logger,'_cybersec_configured'):delattr(logger,'_cybersec_configured')
class NewContracts(Fixtures):
    def setUp(self):
        super().setUp();reset_logger()
        for k in LOG_KEYS:os.environ.pop(k,None)
        self.addCleanup(reset_logger)
    def fresh_denied(self,*args,rc=2):
        before=tree(self.home);self.cli(*args,rc=rc)
        self.assertEqual(tree(self.home),before,'denied command mutated fixture')
        self.assertFalse(self.db.parent.exists(),'denied command initialized DB')
    def test_unconfirmed_worker_no_state_or_log(self):
        os.environ['CYBERSEC_LOG_FILE']=str(self.home/'logs/worker.log')
        self.fresh_denied('alert','worker','--worker-id','fixture')
        self.assertFalse((self.home/'logs').exists())
    def test_unconfirmed_worker_once_no_state(self):self.fresh_denied('alert','worker-once')
    def test_unconfirmed_deliver_no_state(self):self.fresh_denied('alert','deliver','1')
    def test_unconfirmed_retry_no_state(self):self.fresh_denied('alert','retry','1')
    def test_worker_invalid_lease_before_log(self):
        os.environ['CYBERSEC_LOG_FILE']=str(self.home/'logs/worker.log')
        self.fresh_denied('alert','worker','--worker-id','fixture','--confirm','--lease-seconds','4')
        self.assertFalse((self.home/'logs').exists())
    def test_worker_nonfinite_interval_before_log(self):
        os.environ['CYBERSEC_LOG_FILE']=str(self.home/'logs/worker.log')
        self.fresh_denied('alert','worker','--worker-id','fixture','--confirm','--idle-seconds','nan','--max-events','1')
        self.assertFalse((self.home/'logs').exists())
    def test_worker_negative_max_events_no_state(self):
        self.fresh_denied('alert','worker','--worker-id','fixture','--confirm','--max-events','-1')
    def test_worker_invalid_attempt_bound(self):
        self.fresh_denied('alert','worker','--worker-id','fixture','--confirm','--max-attempts','101')
    def test_claim_invalid_lease_no_state(self):
        self.fresh_denied('alert','claim','--worker-id','fixture','--lease-seconds','3601')
    def test_claim_blank_identity_no_state(self):
        self.fresh_denied('alert','claim','--worker-id','  ')
    def test_release_blank_identity_no_state(self):
        self.fresh_denied('alert','release','1','--worker-id','  ')
    def test_delivery_config_valid_no_state(self):
        os.environ.update(CYBERSEC_WEBHOOK_URL='https://notify.invalid/path',CYBERSEC_WEBHOOK_ALLOWED_HOSTS='other.invalid, NOTIFY.INVALID')
        r=json.loads(self.cli('alert','delivery-config'));self.assertTrue(r['valid']);self.assertFalse(self.db.parent.exists())
    def test_delivery_config_mismatch_no_state(self):
        os.environ.update(CYBERSEC_WEBHOOK_URL='https://notify.invalid/path',CYBERSEC_WEBHOOK_ALLOWED_HOSTS='else.invalid')
        r=json.loads(self.cli('alert','delivery-config',rc=1));self.assertFalse(r['valid']);self.assertFalse(self.db.parent.exists())
    def deny_log(self,p,protected=()):
        before={str(f):digest(f) for f in protected};os.environ['CYBERSEC_LOG_FILE']=str(p)
        with self.assertRaises((ValueError,PermissionError)):configure_logging()
        self.assertEqual({str(f):digest(f) for f in protected},before)
        self.assertFalse(logging.getLogger('cybersec').handlers)
    def test_log_database_collision(self):
        self.cli('init');self.deny_log(self.db,(self.db,))
    def test_log_database_sidecar_collision(self):
        self.cli('init');p=pathlib.Path(str(self.db)+'-wal');self.deny_log(p,(self.db,));self.assertFalse(p.exists())
    def test_log_hardlink_database(self):
        self.cli('init');p=self.home/'alias.log';os.link(self.db,p);self.deny_log(p,(self.db,p))
    def test_log_backup_symlink(self):
        self.cli('init');p=self.home/'worker.log';b=pathlib.Path(str(p)+'.1');b.symlink_to(self.db);self.deny_log(p,(self.db,));self.assertFalse(p.exists());self.assertTrue(b.is_symlink())
    def test_log_backup_hardlink(self):
        self.cli('init');p=self.home/'worker.log';b=pathlib.Path(str(p)+'.2');os.link(self.db,b);self.deny_log(p,(self.db,b));self.assertFalse(p.exists())
    def test_log_backup_directory(self):
        p=self.home/'worker.log';b=pathlib.Path(str(p)+'.1');b.mkdir();self.deny_log(p);self.assertFalse(p.exists())
    def test_log_destination_alias_non_db(self):
        p=self.home/'worker.log';x=self.home/'protected.txt';x.write_text('fixture sentinel');os.link(x,p);self.deny_log(p,(x,p))
    def test_log_leaf_symlink(self):
        p=self.home/'worker.log';x=self.home/'protected.txt';x.write_text('fixture sentinel');p.symlink_to(x);self.deny_log(p,(x,))
    def test_log_parent_file_no_mutation(self):
        p=self.home/'ancestor';p.write_text('fixture sentinel');self.deny_log(p/'child.log',(p,))
    def test_log_invalid_numeric_before_parent(self):
        p=self.home/'logs/worker.log';os.environ.update(CYBERSEC_LOG_FILE=str(p),CYBERSEC_LOG_MAX_BYTES='1023',CYBERSEC_LOG_BACKUPS='2')
        with self.assertRaises(ValueError):configure_logging()
        self.assertFalse(p.parent.exists())
    def test_log_rotation_regular_files(self):
        p=self.home/'logs/worker.log';os.environ.update(CYBERSEC_LOG_FILE=str(p),CYBERSEC_LOG_MAX_BYTES='1024',CYBERSEC_LOG_BACKUPS='2')
        configure_logging();logger=logging.getLogger('cybersec');first=list(logger.handlers)
        configure_logging();self.assertEqual(logger.handlers,first)
        with contextlib.redirect_stderr(io.StringIO()):
            # Handler holds its own stream; write directly to rotating file only.
            h=next(h for h in logger.handlers if isinstance(h,logging.FileHandler))
            for ch in 'abc':h.emit(logging.LogRecord('cybersec',logging.INFO,'fixture',1,ch*800,(),None))
        reset_logger();self.assertEqual(p.read_text(),'c'*800+'\n');self.assertEqual(pathlib.Path(str(p)+'.1').read_text(),'b'*800+'\n');self.assertEqual(pathlib.Path(str(p)+'.2').read_text(),'a'*800+'\n')
        self.assertFalse(pathlib.Path(str(p)+'.3').exists())
    def queue_fixture(self):
        self.compare_fixture();self.cli('alert','policy-add','fixture-default');self.cli('alert','evaluate','1')
    def test_claim_release_owner_and_normalization(self):
        self.queue_fixture();a=json.loads(self.cli('alert','claim','--worker-id','  owner  '));self.assertEqual(a['lease_owner'],'owner')
        self.assertFalse(json.loads(self.cli('alert','release',str(a['id']),'--worker-id','other'))['released'])
        self.assertTrue(json.loads(self.cli('alert','release',str(a['id']),'--worker-id','  owner  '))['released'])
        q=json.loads(self.cli('alert','queue-stats'));self.assertEqual((q['leased'],q['due_pending']),(0,2))
    def test_queue_diagnostics_metrics_real_pending(self):
        self.queue_fixture();before=digest(self.db);q=json.loads(self.cli('alert','queue-stats'));self.assertEqual(q['due_pending'],2)
        m=json.loads(self.cli('alert','metrics'));self.assertEqual(m['delivery_attempts']['total_attempts'],0);self.assertEqual(m['queue']['due_pending'],2)
        d=json.loads(self.cli('alert','diagnostics'));self.assertTrue(d['healthy']);self.assertIn('pending_events_due',d['warnings']);self.assertEqual(digest(self.db),before)
    def test_dead_letter_resolution_no_delivery(self):
        self.queue_fixture();a=json.loads(self.cli('alert','claim','--worker-id','fixture'));r=finish_claim(Repository(self.db),a['id'],'fixture',outcome='failed',error='synthetic local receipt; no delivery',max_attempts=1)
        self.assertTrue(r['quarantined']);dl=json.loads(self.cli('alert','dead-letters'));self.assertEqual(dl[0]['event_id'],a['id'])
        self.assertTrue(json.loads(self.cli('alert','resolve-dead-letter',str(a['id'])))['resolved']);self.assertEqual(json.loads(self.cli('alert','dead-letters')),[])
        self.assertFalse(json.loads(self.cli('alert','resolve-dead-letter',str(a['id'])))['resolved']);self.assertEqual(json.loads(self.cli('alert','deliveries')),[])
    def test_worker_once_empty_confirmed_no_delivery(self):
        self.cli('init');r=json.loads(self.cli('alert','worker-once','--confirm','--worker-id','fixture'));self.assertFalse(r['claimed']);self.assertEqual(json.loads(self.cli('alert','deliveries')),[])
    def test_offline_signed_and_tamper_no_db(self):
        # Ephemeral test-only key; no release attestation and no key export.
        key=Ed25519PrivateKey.generate();pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        snap={'synthetic':True};core={'format':'cybersec-policy-evidence-bundle','schema_version':1,'manifest':{'evidence_sha256':hashlib.sha256(canonical(snap)).hexdigest()},'evidence':{'snapshot':snap}}
        pin=hashlib.sha256(canonical(core)).hexdigest();core['manifest']['bundle_sha256']=pin;core['signature']={'algorithm':'Ed25519','value':base64.b64encode(key.sign(pin.encode('ascii'))).decode(),'key_id':'synthetic-only'}
        p=self.home/'fixture.json';pubf=self.home/'pub.txt';p.write_text(json.dumps(core));pubf.write_text(base64.b64encode(pub).decode())
        r=json.loads(self.cli('evidence','verify-offline',str(p),'--public-key',str(pubf)));self.assertTrue(r['signature_valid']);self.assertFalse(r['database_accessed'])
        core['evidence']['snapshot']['synthetic']=False;p.write_text(json.dumps(core));r=json.loads(self.cli('evidence','verify-offline',str(p),'--public-key',str(pubf),rc=1));self.assertFalse(r['valid']);self.assertFalse(self.db.parent.exists())
    def test_init_and_target_list_isolated(self):
        self.cli('init');self.assertTrue(self.db.is_file());self.assertIn('No targets',self.cli('target','list'));self.assertEqual(self.sql('SELECT count(*) FROM scan_jobs'),[(0,)])
    def test_worker_library_invalid_before_queue(self):
        from cybersec.worker import run_worker
        for changes in (dict(idle_seconds=float('nan')),dict(idle_seconds=float('inf')),dict(lease_seconds=4),dict(max_events=-1),dict(max_attempts=101),dict(worker_id='  ')):
            kwargs=dict(worker_id='fixture',confirmed=True);kwargs.update(changes)
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                run_worker(object(),**kwargs)
        self.assertFalse(self.db.parent.exists())
    def test_worker_library_stop_before_queue(self):
        from cybersec.worker import run_worker
        result=run_worker(object(),worker_id='  fixture  ',confirmed=True,stop_requested=lambda:True)
        self.assertTrue(result['stopped']);self.assertEqual(result['processed'],0);self.assertEqual(result['worker_id'],'fixture')
        self.assertFalse(self.db.parent.exists())
    def test_log_upper_bounds_and_rejections(self):
        p=self.home/'newlogs/worker.log';os.environ['CYBERSEC_LOG_FILE']=str(p)
        for size,backups in [('abc','1'),('104857601','1'),('1024','0'),('1024','21'),('1024','nan')]:
            with self.subTest(size=size,backups=backups):
                os.environ.update(CYBERSEC_LOG_MAX_BYTES=size,CYBERSEC_LOG_BACKUPS=backups)
                with self.assertRaises(ValueError):configure_logging()
                self.assertFalse(p.parent.exists())
        os.environ.update(CYBERSEC_LOG_MAX_BYTES='104857600',CYBERSEC_LOG_BACKUPS='20')
        configure_logging();h=next(h for h in logging.getLogger('cybersec').handlers if isinstance(h,logging.FileHandler))
        self.assertEqual((h.maxBytes,h.backupCount),(104857600,20));self.assertTrue(p.is_file())
if __name__=='__main__':
    tests=[name for name in NewContracts.__dict__ if name.startswith('test_')]
    site=pathlib.Path(sysconfig.get_path('purelib')).resolve();assert sys.prefix!=sys.base_prefix and pathlib.Path(cli.__file__).resolve().is_relative_to(site)
    before=tree(site/'cybersec');sentinel=ROOT.parent/'sentinel.txt';pin=digest(sentinel)
    r=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(NewContracts(n) for n in tests))
    data={'tests':r.testsRun,'failures':len(r.failures),'errors':len(r.errors),'skipped':len(r.skipped),'success':r.wasSuccessful(),'kernel':KERNEL,'blocked_events':blocked,'audit_events':len(audit_events),'installed_payload_unchanged':before==tree(site/'cybersec'),'outside_sentinel_unchanged':pin==digest(sentinel),'scans':0,'scope':'New offline lifecycle/configuration/queue/verification tests; no production attestation'}
    (ROOT/'result.json').write_text(json.dumps(data,indent=2))
    sys.exit(0 if r.wasSuccessful() and not blocked and not r.skipped and data['installed_payload_unchanged'] and data['outside_sentinel_unchanged'] else 1)
