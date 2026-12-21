"""Final targeted product changes and previously unexecuted CLI branches.
No scanners or real delivery. Only synthetic queue rows and in-memory opener.
Host inventory dispatch is tested with synthetic observations; native host inventory is separate.
"""
import os,pathlib
from landlock_r23 import restrict
BOUNDARY=None
if os.environ.get('WP01_R23_LANDLOCK')=='required':
    BOUNDARY=restrict(pathlib.Path(os.environ['WP01_R17_SANDBOX']).resolve())
from test_contracts_r22 import *
from test_contracts_r22 import Contracts as Prior, DETAIL, OUTPUT
from cybersec import notifications as nt, stage64_runtime as host
from cybersec.stage65 import preflight as stage65
from cybersec.stage65.ledger import LedgerBlocked
from cybersec import process_supervisor as ps
from cybersec import scanners
from unittest.mock import Mock
import math
class FakeResponse(io.BytesIO):
    def __init__(self,status,body=b'not stored'):
        super().__init__(body);self.status=status
    def getcode(self):return self.status
class Contracts(Prior):
    def call(self,*args,rc=0,mode='real-offline'):
        # Confirmed alert paths are permitted ONLY under the explicit test opener.
        if args[:2] in [('alert','deliver'),('alert','retry'),('alert','worker'),('alert','worker-once')] and '--confirm' in args:
            self.assertTrue(getattr(self,'fake_active',False))
        o,e=io.StringIO(),io.StringIO()
        with contextlib.redirect_stdout(o),contextlib.redirect_stderr(e):
            try:r=cli.main(list(args))
            except SystemExit as exc:r=exc.code
        out,err=o.getvalue(),e.getvalue()
        leaf=' '.join(args[:2]) if args[0] in ('alert','report','job','evidence') else args[0]
        CALLS.append({'case':self._testMethodName,'leaf':leaf,'mode':mode,'argv':list(args),'expected_rc':rc,'actual_rc':r,'stdout_sha256':digest(out.encode()),'stderr_sha256':digest(err.encode())})
        OUTPUT.append({'case':self._testMethodName,'argv':list(args),'out':out,'err':err})
        self.assertEqual(r,rc,(args,out,err));self.assertNotIn('Traceback',err);return out,err
    def test_supervision_default_and_explicit_routes(self):
        for value,want in [(None,False),('',False),('0',False),('1',True)]:
            if value is None:os.environ.pop('CYBERSEC_PROCESS_SUPERVISION',None)
            else:os.environ['CYBERSEC_PROCESS_SUPERVISION']=value
            with patch.object(ps.subprocess,'run',return_value='direct') as direct,patch.object(ps.ProcessSupervisor,'run',return_value='supervised') as supervised:
                result=ps.run_configured_process(['inert-fixture'],timeout=1)
                self.assertEqual(result,'supervised' if want else 'direct')
                self.assertEqual((direct.call_count,supervised.call_count),(int(not want),int(want)))
                if not want:self.assertFalse(direct.call_args.kwargs['shell'])
        self.mark('DISPATCH_SEAMS',(),('PROCESS_SUPERVISION',),routes=4,real_exec=0)
    def test_supervision_worker_cannot_disable(self):
        callback=lambda:False
        for value in ('','0','1'):
            os.environ['CYBERSEC_PROCESS_SUPERVISION']=value
            with patch.object(ps.subprocess,'run',side_effect=AssertionError('direct launch')) as d,patch.object(ps.ProcessSupervisor,'run',return_value='supervised') as s:
                self.assertEqual(ps.run_configured_process(['inert-fixture'],timeout=1,cancelled=callback),'supervised')
                self.assertIs(s.call_args.kwargs['cancelled'],callback);d.assert_not_called()
        self.mark('DISPATCH_SEAMS',(),('PROCESS_SUPERVISION',),worker_forced=True,real_exec=0)
    def test_supervision_invalid_config_fails_before_launch(self):
        for value in ('true','false','2',' 1 ','yes','-1'):
            os.environ['CYBERSEC_PROCESS_SUPERVISION']=value
            for cb in (None,lambda:False):
                with patch.object(ps.subprocess,'run',side_effect=AssertionError('direct launch')) as d,patch.object(ps.ProcessSupervisor,'run',side_effect=AssertionError('supervised launch')) as s:
                    with self.assertRaisesRegex(ValueError,'CYBERSEC_PROCESS_SUPERVISION'):ps.run_configured_process(['inert-fixture'],timeout=1,cancelled=cb)
                    d.assert_not_called();s.assert_not_called()
        self.mark('ADMISSION_DENIAL',(),('PROCESS_SUPERVISION',),invalid_cross_product=12,real_exec=0)
    def test_supervision_nonfinite_bounds_before_launch(self):
        with patch.object(ps.subprocess,'Popen',side_effect=AssertionError('launch')) as p,patch.object(ps.subprocess,'run',side_effect=AssertionError('launch')) as r:
            for n in (float('nan'),float('inf'),-float('inf'),0,-1,True,'1'):
                with self.assertRaises(ValueError):ps.ProcessSupervisor(grace_seconds=n)
                with self.assertRaises(ValueError):ps.ProcessSupervisor(poll_seconds=n)
                with self.assertRaises(ValueError):ps.ProcessSupervisor().run(['inert'],timeout=n)
                with self.assertRaises(ValueError):ps.run_configured_process(['inert'],timeout=n)
            with self.assertRaises(TypeError):ps.run_configured_process(['inert'],timeout=1,cancelled=1)
            p.assert_not_called();r.assert_not_called()
        self.mark('ADMISSION_DENIAL',(),('PROCESS_SUPERVISION',),invalid_numeric_cases=28,real_exec=0)
    def test_production_adapter_denial_before_dispatch(self):
        os.environ['CYBERSEC_RUNTIME_MODE']='production'
        with patch.object(ps,'run_configured_process',side_effect=AssertionError('execution boundary reached')) as block:
            for adapter in (scanners.NucleiAdapter(executable='fixture-not-executable'),scanners.SqlmapConfirmationAdapter(executable='fixture-not-executable')):
                with self.assertRaises(PermissionError):adapter.run(scanners.ScanContext(1,'https://fixture.invalid/',adapter.name,{}))
            block.assert_not_called()
        self.mark('PRODUCTION_DENIAL_ONLY',(),('EXECUTION_MODE','RUNTIME_MODE','PROCESS_SUPERVISION'),adapter_body_execution=False)
    def test_report_manifest_count_schema_tamper(self):
        p,m=self.export_fixture();original=json.loads(m.read_text())
        for key,value in [('counts',dict(original['counts'],targets=True)),('counts',dict(original['counts'],targets=99)),('manifest_version',True),('schema_version',99)]:
            d=dict(original);d[key]=value;m.write_text(json.dumps(d));q=self.stable(lambda:self.j('report','verify','--input',str(p),'--manifest',str(m),rc=1));self.assertTrue(all(q['checks'].values()));self.assertFalse(all(q['metadata_checks'].values()))
        m.write_text(json.dumps(original));self.assertTrue(self.stable(lambda:self.j('report','verify','--input',str(p),'--manifest',str(m)))['valid'])
        self.mark('REAL_OFFLINE',('report verify','report export'),metadata_denied=4)
    def test_report_duplicate_manifest_rejected(self):
        p,m=self.export_fixture();m.write_text(m.read_text().replace('{','{"manifest_version":1,',1))
        self.assertFalse(self.stable(lambda:self.j('report','verify','--input',str(p),'--manifest',str(m),rc=1))['valid'])
        self.mark('REAL_OFFLINE',('report verify',),duplicate_denied=True)
    def test_report_nonfinite_export_rejected_even_matching_hash(self):
        p,m=self.export_fixture();content=p.read_text().replace('"targets": []','"targets": [NaN]')
        self.assertNotEqual(content,p.read_text());p.write_text(content)
        d=json.loads(m.read_text());d['sha256']=sha(p);d['size_bytes']=p.stat().st_size;m.write_text(json.dumps(d))
        self.assertFalse(self.stable(lambda:self.j('report','verify','--input',str(p),'--manifest',str(m),rc=1))['valid'])
        self.mark('REAL_OFFLINE',('report verify',),nonfinite_denied=True)
    def fake(self,statuses):
        self.fake_active=True
        os.environ.update(CYBERSEC_WEBHOOK_URL='https://fixture.invalid/hook',CYBERSEC_WEBHOOK_ALLOWED_HOSTS='fixture.invalid')
        responses=[FakeResponse(s) for s in statuses];opener=Mock();opener.open.side_effect=responses
        return responses,opener
    def test_alert_confirmed_deliver_in_memory(self):
        self.queue(1);self.sql("UPDATE notification_events SET payload_json=? WHERE id=1",(json.dumps({'token':'synthetic-private','fixture':1}),))
        responses,opener=self.fake([204])
        with patch.object(nt,'build_opener',return_value=opener):
            x=self.j('alert','deliver','1','--confirm',mode='memory-transport')
        self.assertEqual(x['outcome'],'sent');self.assertEqual(opener.open.call_count,1);self.assertTrue(responses[0].closed)
        req=opener.open.call_args.args[0];self.assertNotIn(b'synthetic-private',req.data);self.assertIn(b'[REDACTED]',req.data)
        self.assertEqual(self.sql("SELECT status FROM notification_events"),[('acknowledged',)])
        self.mark('IN_MEMORY_TRANSPORT_CLI',('alert deliver',),('WEBHOOK_URL','WEBHOOK_ALLOWED_HOSTS'),response_closed=True,redacted=True,real_transport=0)
    def test_alert_confirmed_retry_in_memory(self):
        self.queue(1);responses,opener=self.fake([503,503,503,204])
        with patch.object(nt,'build_opener',return_value=opener),patch.object(nt.time,'sleep'):
            x=self.j('alert','deliver','1','--confirm',mode='memory-transport');self.assertEqual(x['outcome'],'failed')
            y=self.j('alert','retry','1','--confirm',mode='memory-transport');self.assertEqual(y['outcome'],'sent')
        self.assertTrue(all(r.closed for r in responses));self.assertEqual(opener.open.call_count,4)
        self.assertEqual(self.sql("SELECT outcome,attempt_count FROM notification_deliveries ORDER BY id"),[('failed',3),('sent',1)])
        self.mark('IN_MEMORY_TRANSPORT_CLI',('alert deliver','alert retry'),real_transport=0,durable_attempts=[3,1],closed=4)
    def test_alert_worker_once_in_memory(self):
        self.queue(1);responses,opener=self.fake([204])
        with patch.object(nt,'build_opener',return_value=opener):
            x=self.j('alert','worker-once','--worker-id','fixture','--confirm',mode='memory-transport')
        self.assertTrue(x['claimed']);self.assertTrue(responses[0].closed);self.assertEqual(self.sql("SELECT status,lease_owner FROM notification_events"),[('acknowledged',None)])
        self.mark('IN_MEMORY_TRANSPORT_CLI',('alert worker-once',),lease_released=True,real_transport=0)
    def test_alert_bounded_worker_in_memory(self):
        self.queue(2);responses,opener=self.fake([204,204])
        self.reset_logger();self.addCleanup(self.reset_logger)
        with patch.object(nt,'build_opener',return_value=opener):
            x=self.j('alert','worker','--worker-id','fixture','--max-events','2','--confirm',mode='memory-transport')
        self.assertEqual((x['processed'],x['sent'],x['failed']),(2,2,0));self.assertTrue(all(r.closed for r in responses))
        self.assertEqual(self.sql("SELECT COUNT(*) FROM notification_events WHERE status='acknowledged' AND lease_owner IS NULL"),[(2,)])
        self.mark('IN_MEMORY_TRANSPORT_CLI',('alert worker',),processed=2,real_transport=0)
    def test_alert_http_error_stream_closed(self):
        from urllib.error import HTTPError
        self.queue(1);responses,opener=self.fake([])
        stream=io.BytesIO(b'fixture')
        opener.open.side_effect=HTTPError('https://fixture.invalid/hook',403,'fixture',None,stream)
        with patch.object(nt,'build_opener',return_value=opener):
            x=self.j('alert','deliver','1','--confirm',mode='memory-transport')
        self.assertEqual(x['outcome'],'failed');self.assertTrue(stream.closed);self.assertEqual(opener.open.call_count,1)
        self.mark('IN_MEMORY_TRANSPORT_CLI',('alert deliver',),http_error_stream_closed=True,real_transport=0)
    def test_host_preflight_fixture_dispatch(self):
        h=host.HostAudit('cybersec.stage64.host-inventory.v1','BLOCKED/NO-GO','ubuntu fixture','3.fixture','fixture',None,{'fixture':False},{},('fixture',),False,('fixture',))
        with patch.object(host,'audit_host',return_value=h):
            x=self.stable(lambda:self.j('host-preflight',rc=3,mode='host-inventory-fixture'))
        self.assertFalse(x['production_admitted']);self.assertEqual(x['status'],'BLOCKED/NO-GO')
        self.mark('HOST_OBSERVATION_SEAM',('host-preflight',),actual_host_probe=False)
    def test_host65_preflight_fixture_dispatch(self):
        h=host.HostAudit('cybersec.stage64.host-inventory.v1','BLOCKED/NO-GO','ubuntu fixture','3.fixture','fixture',None,{'fixture':False},{},('fixture',),False,('fixture',))
        with patch.object(stage65,'audit_host',return_value=h),patch.object(stage65,'actual_role_map',side_effect=LedgerBlocked('fixture absent')):
            x=self.stable(lambda:self.j('host65-preflight',rc=3,mode='host-inventory-fixture'))
        self.assertFalse(x['production_admitted']);self.assertFalse(x['checks']['five_separate_service_uids']);self.assertEqual(x['status'],'BLOCKED/NO-GO')
        self.mark('HOST_OBSERVATION_SEAM',('host65-preflight',),actual_host_probe=False)
# Explicit changed-dependency compatibility cases plus actual new cases.
NEW=sorted(n for n in Contracts.__dict__ if n.startswith('test_'))
COMPAT=['test_report_nonempty_export_custom_manifest','test_report_verify_wrong_filename_with_equal_bytes','test_report_verify_boolean_length_and_missing_input','test_report_verify_without_database','test_supervisor_cancel_before_popen','test_supervisor_invalid_arguments_before_mock_launch','test_supervisor_mock_communicate_and_session_contract']
SELECTED=sorted(NEW+COMPAT)
if __name__=='__main__':
    site=pathlib.Path(sysconfig.get_path('purelib')).resolve();assert sys.prefix!=sys.base_prefix and pathlib.Path(cli.__file__).resolve().is_relative_to(site)
    before=snapshot(site/'cybersec');sentinel=ROOT.parent/'sentinel.txt';pin=sha(sentinel)
    r=unittest.TextTestRunner(verbosity=2,resultclass=Outcome).run(unittest.TestSuite(Contracts(n) for n in SELECTED))
    data={'tests':r.testsRun,'failures':len(r.failures),'errors':len(r.errors),'skipped':len(r.skipped),'success':r.wasSuccessful(),'passed_cases':PASS,'selected':SELECTED,'new_cases':NEW,'changed_dependency_cases':COMPAT,'contract_receipts':DETAIL,'calls':CALLS,'outputs':OUTPUT,'kernel':KERNEL,'landlock':BOUNDARY,'blocked_events':BLOCKED,'audit_events':AUDIT,'installed_payload_unchanged':before==snapshot(site/'cybersec'),'outside_sentinel_unchanged':pin==sha(sentinel),'scans':0,'network_transport':0,'live_service_starts':0,'real_delivery_attempts':0,'scope':'Local or user native guarded fixture tests; not independent host attestation.'}
    (ROOT/'result.json').write_text(json.dumps(data,indent=2));sys.exit(0 if r.wasSuccessful() and not BLOCKED and not r.skipped and data['installed_payload_unchanged'] and data['outside_sentinel_unchanged'] and len(DETAIL)==len(SELECTED) else 1)
