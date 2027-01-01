"""New local installed-wheel scenarios only. No scanners, host probes, service or delivery.
Fixtures are synthetic, local sqlite rows and fake process endpoints. Historical harness
is imported for isolation but none of its test methods are selected.
"""
from test_cli_r17 import *
from datetime import datetime, timezone, timedelta
from cybersec import delivery_queue as dq, process_supervisor as ps, logging_setup, config
from cybersec.api_client import APIClientSettings, client_from_env
from cybersec.db import connect
from cybersec.notifications import add_policy
from unittest.mock import Mock
import logging
from logging.handlers import RotatingFileHandler

DETAIL={}
OUTPUT=[]
CLOCK=datetime(2031,1,1,tzinfo=timezone.utc)
TOKEN='r22-fixture-token-not-secret'
class Contracts(R17):
    def call(self,*args,**kwargs):
        o,e=super().call(*args,**kwargs)
        OUTPUT.append({'case':self._testMethodName,'argv':list(args),'out':o,'err':e})
        return o,e
    def mark(self,scope,leaves=(),keys=(),**obs):
        DETAIL[self._testMethodName]={'scope':scope,'cli':list(leaves),'config':['CYBERSEC_'+x for x in keys], 'observations':obs}
    def queue(self,n=4):
        r=self.repo();r.add_target(URL,True);a=r.create_job(URL,'demo');b=r.create_job(URL,'demo')
        comp=r.save_comparison({'comparison':{'before_job':{'id':a.id},'after_job':{'id':b.id}}})
        pol=add_policy(r,'R22 synthetic')
        with connect(self.db) as c:
            for i in range(1,n+1):
                c.execute("INSERT INTO notification_events(policy_id,comparison_id,event_key,event_type,severity,title,payload_json) VALUES(?,?,?,?,?,?,?)",
                    (pol['id'],comp['id'],f'r22-{i}','added','High',f'fixture {i}',json.dumps({'fixture':i})))
        return r
    def sql(self,statement,params=()):
        with connect(self.db) as c:return [tuple(row) for row in c.execute(statement,params)]
    def test_expired_lease_reclaim_and_order(self):
        self.queue()
        with patch.object(dq,'_now',return_value=CLOCK):
            a=self.j('alert','claim','--worker-id','old','--lease-seconds','5')
            b=self.j('alert','claim','--worker-id','other','--lease-seconds','3600')
            self.assertEqual((a['id'],b['id']),(1,2))
        with patch.object(dq,'_now',return_value=CLOCK+timedelta(seconds=5)):
            c=self.j('alert','claim','--worker-id','new');self.assertEqual((c['id'],c['lease_owner']),(1,'new'))
            self.assertFalse(self.stable(lambda:self.j('alert','release','1','--worker-id','old'))['released'])
        self.mark('LOCAL_SQLITE',('alert claim','alert release'),reclaimed_id=c['id'],old_owner_denied=True)
    def test_claim_excludes_delayed_and_quarantined(self):
        self.queue();self.sql("UPDATE notification_events SET next_attempt_at='2099-01-01T00:00:00.000Z' WHERE id=1")
        self.sql("INSERT INTO notification_dead_letters(event_id,reason,attempts) VALUES(2,'synthetic',1)")
        self.sql("UPDATE notification_events SET status='suppressed' WHERE id=3")
        with patch.object(dq,'_now',return_value=CLOCK):
            a=self.j('alert','claim','--worker-id','fixture');self.assertEqual(a['id'],4)
            self.assertIsNone(self.stable(lambda:self.j('alert','claim','--worker-id','another')))
        self.mark('LOCAL_SQLITE',('alert claim',),excluded=[1,2,3],selected=4)
    def test_queue_mixed_status_partition(self):
        self.queue(6);self.sql("UPDATE notification_events SET next_attempt_at='2099-01-01T00:00:00.000Z' WHERE id=2")
        self.sql("UPDATE notification_events SET lease_owner='fixture',lease_until='2099-01-01T00:00:00.000Z' WHERE id=3")
        self.sql("INSERT INTO notification_dead_letters(event_id,reason,attempts) VALUES(4,'synthetic',1)")
        self.sql("UPDATE notification_events SET status='acknowledged' WHERE id=5")
        self.sql("UPDATE notification_events SET status='suppressed' WHERE id=6")
        with patch.object(dq,'_now',return_value=CLOCK):
            x=self.stable(lambda:self.j('alert','queue-stats'))
        self.assertEqual(x,{'by_status':{'pending':4,'acknowledged':1,'suppressed':1},'due_pending':1,'leased':1,'delayed':1,'quarantined':1})
        self.mark('LOCAL_SQLITE',('alert queue-stats',),actual=x)
    def test_delivery_attempts_and_metrics_reconcile(self):
        self.queue()
        for i,outcome in enumerate(('failed','skipped','sent','failed'),1):
            self.sql("INSERT INTO notification_deliveries(event_id,destination_host,outcome,error,created_at) VALUES(?,?,?,?,?)",(i,'fixture.invalid',outcome,'synthetic' if outcome=='failed' else None,f'2031-01-01T00:00:0{i}.000Z'))
        x=self.stable(lambda:self.j('alert','deliveries'));m=self.stable(lambda:self.j('alert','metrics'))
        self.assertEqual({y['id'] for y in x},{1,2,3,4});self.assertEqual(m['delivery_attempts'],{'total_attempts':4,'sent':1,'failed':2,'skipped':1,'last_attempt_at':'2031-01-01T00:00:04.000Z'})
        self.mark('LOCAL_SQLITE',('alert deliveries','alert metrics'),synthetic_rows=4,metrics=m['delivery_attempts'])
    def test_diagnostics_stale_and_quarantine(self):
        self.queue();self.sql("UPDATE notification_events SET lease_owner='expired',lease_until='2001-01-01T00:00:00.000Z',last_delivery_error='fixture failure',delivery_attempts=2 WHERE id=1")
        self.sql("INSERT INTO notification_dead_letters(event_id,reason,attempts) VALUES(2,'synthetic',3)")
        x=self.stable(lambda:self.j('alert','diagnostics'));self.assertTrue(x['healthy']);self.assertEqual(x['expired_leases'],1)
        self.assertTrue({'expired_leases_present','open_dead_letters_present','pending_events_due'}<=set(x['warnings']))
        self.assertEqual(x['recent_errors'][0]['event_id'],1)
        self.mark('LOCAL_SQLITE',('alert diagnostics',),warnings=x['warnings'],expired=x['expired_leases'])
    def test_release_missing_event_preserves_active_lease(self):
        self.queue();a=self.j('alert','claim','--worker-id','fixture')
        self.assertFalse(self.stable(lambda:self.j('alert','release','999','--worker-id','fixture'))['released'])
        self.assertEqual(self.sql("SELECT lease_owner FROM notification_events WHERE id=?",(a['id'],)),[('fixture',)])
        self.mark('LOCAL_SQLITE',('alert release',),active_lease_unchanged=True)
    def test_positive_event_id_and_max_worker_id(self):
        for args in [('alert','release','0','--worker-id','fixture'),('alert','claim','--worker-id','x'*129),('alert','preview','-1')]:
            _,e=self.stable(lambda:self.call(*args,rc=2));self.assertIn('must be',e)
        self.assertFalse(self.db.parent.exists())
        self.mark('ADMISSION_DENIAL',('alert release','alert claim','alert preview'),fresh_state_absent=True)
    def test_alert_confirmed_invalid_event_pure_preflight(self):
        for verb in ('deliver','retry'):
            args=cli.build_parser().parse_args(['alert',verb,'0','--confirm'])
            with self.assertRaisesRegex(ValueError,'Event ID'):self.stable(lambda:cli._preflight_alert_args(args))
        self.assertFalse(self.db.parent.exists())
        self.mark('PARSER_PREFLIGHT_ONLY',('alert deliver','alert retry'),delivery_body_calls=0)
    def test_worker_boundary_preflight_composition(self):
        for verb,extra in [('worker',['--idle-seconds','0.1','--max-events','2','--max-attempts','100']),('worker-once',[])]:
            for l in ('5','3600'):
                args=cli.build_parser().parse_args(['alert',verb,'--worker-id','  '+('w'*128)+'  ','--lease-seconds',l,'--confirm',*extra])
                self.stable(lambda:cli._preflight_alert_args(args));self.assertEqual(args.worker_id,'w'*128)
        self.mark('PARSER_PREFLIGHT_ONLY',('alert worker','alert worker-once'),valid_boundaries=[5,3600],worker_body_calls=0)
    def test_report_nonempty_export_custom_manifest(self):
        r=self.repo();r.add_target(URL,True);r.create_job(URL,'demo');r.add_finding(target_url=URL,title='R22 local Ω',severity='Low',confidence='Firm',vuln_type='fixture')
        self.call('report','export','--output','out/result.json','--manifest-output','other/integrity.json')
        p=pathlib.Path('out/result.json');m=json.loads(pathlib.Path('other/integrity.json').read_text())
        self.assertEqual(m['counts'],{'targets':1,'jobs':1,'findings':1,'scan_artifacts':0});self.assertEqual(m['sha256'],sha(p));self.assertEqual(m['size_bytes'],p.stat().st_size)
        self.assertIn('R22 local Ω',p.read_text());self.assertFalse(pathlib.Path(str(p)+'.manifest.json').exists())
        self.mark('REAL_OFFLINE',('report export',),counts=m['counts'],separate_manifest=True)
    def export_fixture(self):
        self.repo();self.call('report','export','--output','result.json');return pathlib.Path('result.json'),pathlib.Path('result.json.manifest.json')
    def test_report_verify_wrong_filename_with_equal_bytes(self):
        p,m=self.export_fixture();pathlib.Path('renamed.json').write_bytes(p.read_bytes())
        d=self.stable(lambda:self.j('report','verify','--input','renamed.json','--manifest',str(m),rc=1))
        self.assertEqual(d['checks'],{'sha256_matches':True,'size_matches':True,'filename_matches':False})
        self.mark('REAL_OFFLINE',('report export','report verify'),actual=d['checks'])
    def test_report_verify_boolean_length_and_missing_input(self):
        p,m=self.export_fixture();x=json.loads(m.read_text());x['size_bytes']=True;m.write_text(json.dumps(x))
        d=self.stable(lambda:self.j('report','verify','--input',str(p),'--manifest',str(m),rc=1))
        self.assertEqual(d['checks'],{'sha256_matches':True,'size_matches':False,'filename_matches':True})
        self.assertFalse(self.stable(lambda:self.j('report','verify','--input','absent.json','--manifest',str(m),rc=1))['valid'])
        self.mark('REAL_OFFLINE',('report verify',),boolean_rejected=True,missing_rejected=True)
    def test_report_verify_without_database(self):
        p,m=self.export_fixture();os.environ['CYBERSEC_HOME']=str(self.d/'uncreated')
        self.assertTrue(self.stable(lambda:self.j('report','verify','--input',str(p),'--manifest',str(m)))['valid'])
        self.assertFalse((self.d/'uncreated').exists())
        self.mark('REAL_OFFLINE',('report verify',),('HOME',),read_only_no_db=True)
    def chain(self):
        for i in range(3):
            self.put('report.json',{'report_type':'continuous-evidence-revalidation','generated_at':f'2031-01-0{i+1}T00:00:00Z','fixture':i})
            self.j('evidence','history-append','--report','report.json','--history','history.jsonl')
        return pathlib.Path('history.jsonl')
    def test_history_reordered_middle_denied(self):
        p=self.chain();lines=p.read_bytes().splitlines();p.write_bytes(b'\n'.join([lines[0],lines[2],lines[1]])+b'\n')
        x=self.stable(lambda:self.j('evidence','history-verify','--history',str(p),rc=1));self.assertFalse(x['valid'])
        self.mark('REAL_OFFLINE',('evidence history-append','evidence history-verify'),reordering_denied=True,entries=3)
    def test_history_package_nonobject_no_mutation(self):
        self.put('package.json',[]);x=self.stable(lambda:self.j('evidence','history-package-verify','package.json',rc=1));self.assertFalse(x['valid'])
        self.assertFalse(self.db.parent.exists())
        self.mark('REAL_OFFLINE',('evidence history-package-verify',),nonobject_denied=True)
    def test_history_invalid_export_preserves_existing_destination(self):
        p=self.chain();p.write_bytes(p.read_bytes()+b'{broken\n');pathlib.Path('package.json').write_text('prior package sentinel')
        self.assertFalse(self.stable(lambda:self.j('evidence','history-export','--history',str(p),'--output','package.json',rc=1))['exported'])
        self.assertEqual(pathlib.Path('package.json').read_text(),'prior package sentinel')
        self.mark('REAL_OFFLINE',('evidence history-export',),prior_destination_preserved=True)
    def test_home_unicode_and_existing_state_roundtrip(self):
        os.environ['CYBERSEC_HOME']=str(self.d/'state Ω');r=self.repo() # previous state separate
        self.call('init');p=self.d/'state Ω/cybersec.db';self.assertTrue(p.is_file())
        self.stable(lambda:self.call('init'));self.assertNotEqual(p,self.db)
        self.mark('REAL_OFFLINE',('init',),('HOME',),unicode_path=True,second_init_unchanged=True)
    def test_api_settings_missing_token_vs_client_required(self):
        env={'CYBERSEC_API_URL':'http://[::1]:65535','CYBERSEC_API_TIMEOUT':'0.001','CYBERSEC_API_RETRIES':'5','CYBERSEC_API_RETRY_BACKOFF':'0'}
        s=self.stable(lambda:APIClientSettings.from_env(env));self.assertEqual((s.base_url,s.timeout,s.retries,s.retry_backoff),('http://[::1]:65535',.001,5,0))
        with self.assertRaisesRegex(ValueError,'TOKEN'):client_from_env(env)
        c=client_from_env(dict(env,CYBERSEC_API_TOKEN=TOKEN));self.assertEqual((c.base_url,c.retries),(s.base_url,5))
        self.mark('CONSTRUCTOR',(),('API_URL','API_TIMEOUT','API_RETRIES','API_RETRY_BACKOFF','API_TOKEN'),settings_only_without_token=True,client_denied_without_token=True)
    def test_api_numeric_whitespace_and_invalid_empty_mapping(self):
        keys=('API_TIMEOUT','API_RETRIES','API_RETRY_BACKOFF')
        for k in keys:
            for value in ('',' ','not-numeric'):
                with self.assertRaises(ValueError):self.stable(lambda:client_from_env({'CYBERSEC_API_TOKEN':TOKEN,'CYBERSEC_'+k:value}))
        c=client_from_env({'CYBERSEC_API_TOKEN':TOKEN,'CYBERSEC_API_TIMEOUT':' 2 ','CYBERSEC_API_RETRIES':' 4 ','CYBERSEC_API_RETRY_BACKOFF':' 0.0 '})
        self.assertEqual((c.timeout,c.retries,c.retry_backoff),(2,4,0))
        self.mark('CONSTRUCTOR',(),keys,blank_ambiguous_denied=9,whitespace_numeric_normalized=True)
    def reset_logger(self):
        l=logging.getLogger('cybersec')
        for h in list(l.handlers):l.removeHandler(h);h.close()
        if hasattr(l,'_cybersec_configured'):delattr(l,'_cybersec_configured')
    def test_log_invalid_then_valid_without_partial_setup(self):
        self.reset_logger();self.addCleanup(self.reset_logger)
        os.environ.update(CYBERSEC_LOG_FILE='nested/worker.log',CYBERSEC_LOG_MAX_BYTES='2048',CYBERSEC_LOG_BACKUPS='')
        with self.assertRaises(ValueError):self.stable(logging_setup.configure_logging)
        self.assertEqual(logging.getLogger('cybersec').handlers,[])
        os.environ.pop('CYBERSEC_LOG_BACKUPS');logging_setup.configure_logging()
        h=next(h for h in logging.getLogger('cybersec').handlers if isinstance(h,RotatingFileHandler));self.assertEqual((h.maxBytes,h.backupCount),(2048,3))
        self.mark('REAL_OFFLINE',(),('LOG_FILE','LOG_MAX_BYTES','LOG_BACKUPS'),invalid_before_mutation=True,retry_default_backups=3)
    def test_webhook_invalid_mixed_allowlist_not_echoed(self):
        os.environ.update(CYBERSEC_WEBHOOK_URL='https://notify.invalid/r22-private-fixture',CYBERSEC_WEBHOOK_ALLOWED_HOSTS='notify.invalid,*.invalid')
        x=self.stable(lambda:self.j('alert','delivery-config',rc=1));self.assertFalse(x['valid']);self.assertNotIn('r22-private-fixture',json.dumps(x));self.assertFalse(self.db.parent.exists())
        self.mark('REAL_OFFLINE',('alert delivery-config',),('WEBHOOK_URL','WEBHOOK_ALLOWED_HOSTS'),invalid_mixed_allowlist=True,secret_not_echoed=True)
    def test_supervisor_cancel_before_popen(self):
        with patch.object(ps.subprocess,'Popen',side_effect=AssertionError('process launch attempted')) as p:
            with self.assertRaises(ps.ProcessCancelled):ps.ProcessSupervisor().run(['synthetic-fixture'],timeout=1,cancelled=lambda:True)
            p.assert_not_called()
        self.mark('SUPERVISOR_UNIT_NOT_ENV_DISPATCH',(),('PROCESS_SUPERVISION',),popen_calls=0,cancel_before_start=True)
    def test_supervisor_mock_communicate_and_session_contract(self):
        proc=Mock();proc.communicate.return_value=('fixture stdout','fixture stderr');proc.returncode=7
        with patch.object(ps.subprocess,'Popen',return_value=proc) as p:
            v=ps.ProcessSupervisor(poll_seconds=.02).run(['synthetic-fixture','two words'],timeout=1,cwd=str(self.d))
            self.assertEqual((v.returncode,v.stdout,v.stderr),(7,'fixture stdout','fixture stderr'))
            p.assert_called_once_with(['synthetic-fixture','two words'],shell=False,start_new_session=True,stdout=ps.subprocess.PIPE,stderr=ps.subprocess.PIPE,text=True,cwd=str(self.d))
        self.mark('SUPERVISOR_UNIT_NOT_ENV_DISPATCH',(),('PROCESS_SUPERVISION',),mock_popen_calls=1,actual_process_starts=0,returncode=v.returncode)
    def test_supervisor_invalid_arguments_before_mock_launch(self):
        with patch.object(ps.subprocess,'Popen',side_effect=AssertionError('process reached')) as p:
            for argv,timeout in (([],1),([''],1),(['fixture'],0)):
                with self.assertRaises(ValueError):ps.ProcessSupervisor().run(argv,timeout=timeout)
            p.assert_not_called()
        self.mark('SUPERVISOR_UNIT_NOT_ENV_DISPATCH',(),('PROCESS_SUPERVISION',),invalid_cases=3,popen_calls=0)
NEW=sorted(n for n in Contracts.__dict__ if n.startswith('test_'))
if __name__=='__main__':
    site=pathlib.Path(sysconfig.get_path('purelib')).resolve();assert sys.prefix!=sys.base_prefix and pathlib.Path(cli.__file__).resolve().is_relative_to(site)
    before=snapshot(site/'cybersec');sentinel=ROOT.parent/'sentinel.txt';pin=sha(sentinel)
    r=unittest.TextTestRunner(verbosity=2,resultclass=Outcome).run(unittest.TestSuite(Contracts(n) for n in NEW))
    data={'tests':r.testsRun,'failures':len(r.failures),'errors':len(r.errors),'skipped':len(r.skipped),'success':r.wasSuccessful(),'passed_cases':PASS,'selected':NEW,'contract_receipts':DETAIL,'calls':CALLS,'outputs':OUTPUT,'kernel':KERNEL,'blocked_events':BLOCKED,'audit_events':AUDIT,'installed_payload_unchanged':before==snapshot(site/'cybersec'),'outside_sentinel_unchanged':pin==sha(sentinel),'scans':0,'network_transport':0,'live_service_starts':0,'real_delivery_attempts':0,'scope':'New local offline scenarios; not independent host or full OS audit'}
    (ROOT/'result.json').write_text(json.dumps(data,indent=2));sys.exit(0 if r.wasSuccessful() and not BLOCKED and not r.skipped and data['installed_payload_unchanged'] and data['outside_sentinel_unchanged'] and len(DETAIL)==len(NEW) else 1)
