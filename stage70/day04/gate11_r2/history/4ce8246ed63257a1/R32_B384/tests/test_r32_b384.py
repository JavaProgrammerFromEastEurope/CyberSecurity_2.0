"""Local synthetic-only tests. No network, Docker, real operator or SSH."""
import ast,copy,hashlib,io,json,os,pathlib,re,tempfile,textwrap,unittest,zipfile
from unittest import mock
import r32_b384 as b
import receipt_patch as p
from fixtures import synthetic

class Blocked(Exception):pass
def gate(ok,msg):
    if not ok:raise Blocked(msg)
class API:
    def __init__(self,id='1',url='http://day03-target:8080/a'):
        self.id=id;self.url=url;self.calls=[]
    def call(self,*args):
        self.calls.append(args)
        return {'message':{'id':self.id,'requestHeader':'GET '+self.url+' HTTP/1.1\r\nCookie: SECRET\r\n','responseBody':'SECRET'}}

class Candidate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.addClassCleanup(cls.tmp.cleanup)
        cls.r31,cls.r9=b.restore(b.ROOT.parent,pathlib.Path(cls.tmp.name))
        cls.original=(cls.r9/'r9_runtime_patch.py').read_bytes()
        cls.patched=p.patched_runtime(cls.original,b.ROOT/'r21_ajax_contract.py')
        ns={};exec(compile(cls.patched,'r9_runtime_patch.py','exec'),ns)
        cls.patchns=ns
        cls.ns={'gate':gate,'re':re,'sha':lambda x:'a'*64,'Path':pathlib.Path,'__file__':__file__}
        exec(compile(ns['HELPER'],'vm_helper.py','exec'),cls.ns)
    def test_exact_pins(self):
        self.assertEqual(p.sha(self.original),p.PIN_RUNTIME);self.assertEqual(p.sha((self.r9/'r9_launcher.py').read_bytes()),b.PIN_R9_LAUNCHER)
    def test_minimal_receipt(self):
        d={};a=API();u=self.ns['r9_resolve_ajax_url']({'id':'1'},a,d)
        self.assertEqual(u,a.url);self.assertEqual(len(a.calls),1);self.assertNotIn('SECRET',json.dumps(d));self.assertEqual(d['r32_raw_ajax_receipts'],[{'result_id':'1','message':{'id':'1','requestHeader':'GET http://day03-target:8080/a HTTP/1.1'}}])
    def test_id_mismatch(self):
        with self.assertRaises((ValueError,Blocked)):self.ns['r9_resolve_ajax_url']({'id':'1'},API(id='2'),{})
    def test_id_missing(self):
        with self.assertRaises((ValueError,Blocked)):self.ns['r9_resolve_ajax_url']({'id':'1'},API(id=None),{})
    def test_scope(self):
        for u in ['http://example.test/','http://day03-target:8081/','http://day03-target:8080/a#x','http://day03-target:8080/a\\b']:
            with self.subTest(u=u),self.assertRaises((Blocked,ValueError)):self.ns['r9_resolve_ajax_url']({'id':'1'},API(url=u),{})
    def test_wrong_source(self):
        with self.assertRaises(ValueError):p.patched_runtime(self.original+b'\n',b.ROOT/'r21_ajax_contract.py')
    def test_gate_receipts(self):
        s,rs=synthetic();c=s['checks'];c['ajax_diagnostic']['r32_raw_ajax_receipts']=rs
        ns=dict(self.ns,state=s,result={'ajax_result_count':3,'ajax_in_scope_results':[b.validate_trial.__globals__['resolve_message'](r)[1] for r in rs]})
        exec(textwrap.dedent(p.GATE),ns);self.assertEqual(c['r32_receipts_before_second_passive'],'PASS')
    def test_gate_no_receipts(self):
        with self.assertRaises(Blocked):exec(textwrap.dedent(p.GATE),dict(self.ns,state={'checks':{'ajax_diagnostic':{}}},result={'ajax_result_count':1}))
    def test_gate_duplicate(self):
        s,rs=synthetic();s['checks']['ajax_diagnostic']['r32_raw_ajax_receipts']=[rs[0]]*3
        with self.assertRaises(Blocked):exec(textwrap.dedent(p.GATE),dict(self.ns,state=s,result={'ajax_result_count':3}))
    def test_b_guard(self):
        self.assertIn(b"gate(r8_mode=='ONE_B_ONLY','R32_B_ONLY_REQUIRED')",self.patched)
        self.assertIn(b'r8_single_b=True',self.patched)
    def test_terminal_allowlist(self):
        t=b.terminal_module();self.assertTrue(t.verify_command(['r9_launcher.py','--mode','b-control'],'b-control'))
        for mode,cmd in [('paired-diagnostic',['r18_driver.py','--mode','paired-diagnostic']),('b-control',['r9_launcher.py','--mode','b-control','--yes']),('b-control',['other.py'])]:
            with self.assertRaises(ValueError):t.verify_command(cmd,mode)
    def test_platform_gate(self):
        with mock.patch.object(b.sys,'platform','linux'),self.assertRaisesRegex(ValueError,'MACOS'):b.remote_preconditions()
    def test_tty_gate(self):
        with mock.patch.object(b.sys,'platform','darwin'),mock.patch.object(b.os,'isatty',return_value=False),self.assertRaisesRegex(ValueError,'TTY'):b.remote_preconditions()
    def test_preset_gate(self):
        with mock.patch.object(b.sys,'platform','darwin'),mock.patch.object(b.os,'isatty',return_value=True),mock.patch.dict(os.environ,{'CYBERSEC_R8_B_CONTROL':'ONE_B_ONLY'}),self.assertRaisesRegex(ValueError,'PRESET'):b.remote_preconditions()
    def test_lock(self):
        with tempfile.TemporaryDirectory() as td:
            f=pathlib.Path(td)/'lock'
            with b.operator_lock(f):
                with self.assertRaises(BlockingIOError):
                    with b.operator_lock(f):pass
    def test_unsafe_lock(self):
        with tempfile.TemporaryDirectory() as td:
            f=pathlib.Path(td)/'lock';f.write_text('');f.chmod(0o666)
            with self.assertRaises(ValueError):
                with b.operator_lock(f):pass
    def test_json_duplicate(self):
        with self.assertRaises(ValueError):b.strict_json(b'{"a":1,"a":2}')

ENGINE='a'*64

def bundle_bytes(prefix,files):
    d={k:v for k,v in files.items()};d['SHA256SUMS.txt']=''.join(p.sha(v)+'  '+k+'\n' for k,v in sorted(files.items())).encode()
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w') as z:
        for k,v in d.items():z.writestr(prefix+'/'+k,v)
    return out.getvalue()

def fixture(path,mutate=None,summary_mutate=None):
    s,rs=synthetic();c=s['checks'];c['ajax_diagnostic']['r32_raw_ajax_receipts']=rs;c['r32_receipts_before_second_passive']='PASS';c['r32_engine_sha256']=ENGINE
    c['v75_container_pid_numeric_after'].update(pids_denied_local=0,oom=0,oom_kill=0);c['v75_compose_quiescence']='PASS';c['docker_after_cleanup']={k:{'present':False} for k in ('cybersec-day03-zap','cybersec-day03-target')}
    if mutate:mutate(s)
    vm=bundle_bytes('SYNTHETIC_VM',{'ZAP_FOCUSED_STATUS.json':json.dumps(s).encode()})
    su={'status':'BLOCKED','reason':'R8_B_CONTROL_COMPLETED_NOT_AB_ACCEPTANCE','production':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED','trials':[{'arm':'B','pid_budget':384,'replicate':1,'vm_exit_code':0}]}
    if summary_mutate:summary_mutate(su)
    raw=bundle_bytes('SYNTHETIC_MAC',{'V75_AB_SUMMARY.json':json.dumps(su).encode(),'R1_B/test.zip':vm,'R1_B/test.zip.sha256':(p.sha(vm)+'  test.zip\n').encode()})
    path.write_bytes(raw);path.with_suffix('.zip.sha256').write_text(p.sha(raw)+'  '+path.name+'\n')

class Evidence(unittest.TestCase):
    def check_fixture(self,mutate=None,summary_mutate=None,negative=False):
        with tempfile.TemporaryDirectory() as td:
            path=pathlib.Path(td)/'synthetic.zip';fixture(path,mutate,summary_mutate)
            if negative:
                with self.assertRaises((ValueError,KeyError)):b.verify_mac_evidence(path,ENGINE)
            else:self.assertEqual(b.verify_mac_evidence(path,ENGINE)['message_ids_verified'],3)
    def test_positive(self):self.check_fixture()
    def test_missing_receipts(self):self.check_fixture(lambda s:s['checks']['ajax_diagnostic'].pop('r32_raw_ajax_receipts'),negative=True)
    def test_denial(self):self.check_fixture(lambda s:s['checks']['v75_container_pid_numeric_after'].update(pids_denied_local=1),negative=True)
    def test_oom(self):self.check_fixture(lambda s:s['checks']['v75_container_pid_numeric_after'].update(oom=1),negative=True)
    def test_cleanup(self):self.check_fixture(lambda s:s['checks']['docker_after_cleanup']['cybersec-day03-zap'].update(present=True),negative=True)
    def test_engine_mismatch(self):self.check_fixture(lambda s:s['checks'].update(r32_engine_sha256='b'*64),negative=True)
    def test_old_arm(self):self.check_fixture(summary_mutate=lambda s:s['trials'][0].update(arm='A',pid_budget=256),negative=True)
    def test_multiple_trials(self):self.check_fixture(summary_mutate=lambda s:s['trials'].append(s['trials'][0]),negative=True)
    def test_second_passive(self):self.check_fixture(lambda s:s.update(passive='NOT_RUN'),negative=True)
    def test_no_production_pass(self):self.check_fixture(summary_mutate=lambda s:s.update(production='GO'),negative=True)
class Orchestration(unittest.TestCase):
    def scenario(self,audit_codes,process,verify=True):
        calls=[]
        with tempfile.TemporaryDirectory() as td:
            h=pathlib.Path(td);e=h/'Documents/CyberSecurity_2.0/EVIDENCE';e.mkdir(parents=True)
            def audit(*args,**kw):calls.append('audit');return audit_codes.pop(0)
            def trial(*args):
                calls.append('B');fixture(e/'ZAP_FOCUSED_MAC_V75_PID_AB_SYNTHETIC.zip');return process
            def v(*args):calls.append('verify');return {'admission':'SYNTHETIC_ONLY'}
            with mock.patch.object(b,'remote_preconditions'),mock.patch.object(b,'ROOT',h),mock.patch.object(b.Path,'home',return_value=h),mock.patch.object(b.subprocess,'call',side_effect=audit),mock.patch.object(b,'terminal_module',return_value=mock.Mock(run_with_pty=trial)),mock.patch.object(b,'verify_mac_evidence',side_effect=v):
                if verify:self.assertEqual(b.b_control(h,h,ENGINE),4)
                else:
                    with self.assertRaises(KeyboardInterrupt if process.get('interrupted') else ValueError):b.b_control(h,h,ENGINE)
            reports=list(e.glob('R32_B384_REVIEW_*.json'));self.assertEqual(len(reports),1)
            self.assertEqual(json.loads(reports[0].read_text())['production'],'BLOCKED/NO-GO')
        return calls
    def test_order(self):self.assertEqual(self.scenario([0,0],{'interrupted':False,'local_process_group':'GONE','exit_code':4}),['audit','B','audit','verify'])
    def test_pre_audit_denial(self):self.assertEqual(self.scenario([4],{},False),['audit'])
    def test_post_audit_denial(self):self.assertEqual(self.scenario([0,4],{'interrupted':False,'local_process_group':'GONE','exit_code':4},False),['audit','B','audit'])
    def test_interrupt_no_promotion(self):self.assertEqual(self.scenario([0],{'interrupted':True,'local_process_group':'GONE','exit_code':130},False),['audit','B'])
    def test_group_remaining(self):self.assertEqual(self.scenario([0],{'interrupted':False,'local_process_group':'UNVERIFIED','exit_code':4},False),['audit','B'])
    def test_unexpected_success_code(self):self.assertEqual(self.scenario([0,0],{'interrupted':False,'local_process_group':'GONE','exit_code':0},False),['audit','B','audit'])

class LocalPTY(unittest.TestCase):
    def test_local_relay(self):
        import pty,threading,time
        t=b.terminal_module();master,slave=pty.openpty()
        def writer():
            time.sleep(.15)
            try:os.write(master,b'TEST_TOKEN\n')
            except OSError:pass
        th=threading.Thread(target=writer,daemon=True);th.start()
        try:
            r=t._run_owned(['-c','import sys; sys.exit(0 if sys.stdin.readline().strip()=="TEST_TOKEN" else 3)'],'/','b-control',input_fd=slave,output_fd=slave,fixture=True)
            self.assertEqual(r['exit_code'],0);self.assertEqual(r['local_process_group'],'GONE')
        finally:th.join(timeout=.5);os.close(slave);os.close(master)
    def test_local_interrupt(self):
        import pty,threading,time
        t=b.terminal_module();master,slave=pty.openpty()
        def writer():
            time.sleep(.15)
            try:os.write(master,b'\x03')
            except OSError:pass
        th=threading.Thread(target=writer,daemon=True);th.start()
        try:
            r=t._run_owned(['-c','import time;time.sleep(20)'],'/','b-control',input_fd=slave,output_fd=slave,fixture=True)
            self.assertEqual(r['exit_code'],130);self.assertTrue(r['interrupted']);self.assertEqual(r['remote_quiescence_after_interrupt'],'UNVERIFIED')
        finally:th.join(timeout=.5);os.close(slave);os.close(master)

if __name__=='__main__':unittest.main()
