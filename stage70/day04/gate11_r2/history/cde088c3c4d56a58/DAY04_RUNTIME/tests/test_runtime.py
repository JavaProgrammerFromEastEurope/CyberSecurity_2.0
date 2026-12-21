import concurrent.futures, copy, http.server, json, os, pathlib, sqlite3, subprocess, sys, tempfile, time, unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import runtime as r
from fixture import fixture, Handler

class Runtime(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=pathlib.Path(self.tmp.name)/'ledger.sqlite'
        self.keys={x:Ed25519PrivateKey.generate() for x in ('requester','reviewer')}; self.reg={'schema':'reference-ed25519-v1','keys':{x:{'role':x,'public_key':k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex(),'enabled':True} for x,k in self.keys.items()}};self.pin=r.sha(r.canonical(self.reg));self.now=r.utc_now();self.body={'schema':'day04-reference-v1','mode':'REFERENCE_ONLY','fixture':r.FIXTURE,'baseline_sha256':r.BASE,'approval_id':'TEST_1','requester':'requester','reviewer':'reviewer','issued':self.now-1,'expires':self.now+120,'pid_budget':384,'max_requests':2,'max_seconds':10,'fixture_port':12345}
    def sig(self,body=None):
        body=self.body if body is None else body;return {x:k.sign(r.DOMAIN+x.encode()+b'\x00'+r.canonical(body)).hex() for x,k in self.keys.items()}
    def verify(self,body=None,sigs=None,registry=None,pin=None,now=None):
        body=self.body if body is None else body;return r.verify_approval(body,self.sig(body) if sigs is None else sigs,self.reg if registry is None else registry,self.pin if pin is None else pin,self.now if now is None else now)
    def session(self,ledger,port):
        body=dict(self.body,fixture_port=port);return r.ReferenceSession(body,self.sig(body),self.reg,self.pin,ledger,port)
    def test_signed(self):self.assertEqual(self.verify(),r.sha(r.canonical(self.body)))
    def test_tamper(self):
        with self.assertRaisesRegex(r.Blocked,'SIGNATURE_INVALID'):self.verify(dict(self.body,max_requests=1),self.sig())
    def test_registry_pin(self):
        with self.assertRaisesRegex(r.Blocked,'REGISTRY_PIN'):self.verify(pin='a'*64)
    def test_revoked(self):
        reg=copy.deepcopy(self.reg);reg['keys']['reviewer']['enabled']=False
        with self.assertRaisesRegex(r.Blocked,'KEY_ROLE'):self.verify(registry=reg,pin=r.sha(r.canonical(reg)))
    def test_same_key(self):
        reg=copy.deepcopy(self.reg);reg['keys']['reviewer']['public_key']=reg['keys']['requester']['public_key']
        with self.assertRaisesRegex(r.Blocked,'KEY_IDENTITY'):self.verify(registry=reg,pin=r.sha(r.canonical(reg)))
    def test_bad_role(self):
        reg=copy.deepcopy(self.reg);reg['keys']['reviewer']['role']='requester'
        with self.assertRaisesRegex(r.Blocked,'KEY_ROLE'):self.verify(registry=reg,pin=r.sha(r.canonical(reg)))
    def test_wrong_baseline(self):
        with self.assertRaisesRegex(r.Blocked,'APPROVAL_SCOPE'):self.verify(dict(self.body,baseline_sha256='0'*64))
    def test_production(self):
        with self.assertRaisesRegex(r.Blocked,'APPROVAL_SCOPE'):self.verify(dict(self.body,mode='PRODUCTION'))
    def test_wrong_fixture(self):
        with self.assertRaisesRegex(r.Blocked,'APPROVAL_SCOPE'):self.verify(dict(self.body,fixture='https://example.test/'))
    def test_expired(self):
        with self.assertRaisesRegex(r.Blocked,'EXPIRY'):self.verify(now=self.body['expires'])
    def test_future(self):
        with self.assertRaisesRegex(r.Blocked,'EXPIRY'):self.verify(now=self.body['issued']-1)
    def test_pid(self):
        for p in (256,320,512,True,384.0,'384'):
            with self.subTest(p=p),self.assertRaisesRegex(r.Blocked,'PID_POLICY'):self.verify(dict(self.body,pid_budget=p))
    def test_bounds(self):
        for k,v in [('max_requests',101),('max_requests',True),('max_seconds',61),('max_seconds',0)]:
            with self.subTest(k=k,v=v),self.assertRaisesRegex(r.Blocked,'LIMIT'):self.verify(dict(self.body,**{k:v}))
    def test_real_loopback(self):
        ledger=r.Ledger(self.path)
        with fixture() as port:
            with self.session(ledger,port) as s:
                self.assertTrue(s.request()['marker']);self.assertEqual(s.request('HEAD')['status'],200)
        self.assertEqual(ledger.status('TEST_1'),('COMPLETE',2,2))
    def test_budget(self):
        ledger=r.Ledger(self.path)
        with fixture() as port:
            with self.assertRaisesRegex(r.Blocked,'REQUEST_BUDGET'):
                with self.session(ledger,port) as s:s.request();s.request();s.request()
        self.assertEqual(ledger.status('TEST_1'),('FAILED',2,2))
    def test_scope_before_reservation(self):
        ledger=r.Ledger(self.path)
        with fixture() as port:
            with self.assertRaisesRegex(r.Blocked,'REFERENCE_SCOPE'):
                with self.session(ledger,port) as s:s.request('POST','/external')
        self.assertEqual(ledger.status('TEST_1'),('FAILED',0,2))
    def test_deadline(self):
        ledger=r.Ledger(self.path)
        with fixture() as port:
            with self.assertRaisesRegex(r.Blocked,'SESSION_DEADLINE'):
                with self.session(ledger,port) as s:s.deadline=time.monotonic()-1;s.request()
        self.assertEqual(ledger.status('TEST_1'),('FAILED',0,2))
    def test_redirect_not_followed(self):
        class Redirect(Handler):
            def do_GET(self):self.send_response(302);self.send_header('Location','http://example.test/');self.end_headers()
        ledger=r.Ledger(self.path)
        with fixture(Redirect) as port:
            with self.assertRaisesRegex(r.Blocked,'HTTP_STATUS'):
                with self.session(ledger,port) as s:s.request()
        self.assertEqual(ledger.status('TEST_1'),('FAILED',1,2))
    def test_response_bound(self):
        class Large(Handler):
            def do_GET(self):self.send_response(200);self.send_header('Content-Length','4097');self.end_headers();self.wfile.write(b'a'*4097)
        ledger=r.Ledger(self.path)
        with fixture(Large) as port:
            with self.assertRaisesRegex(r.Blocked,'RESPONSE_LIMIT'):
                with self.session(ledger,port) as s:s.request()
        self.assertEqual(ledger.status('TEST_1'),('FAILED',1,2))
    def test_replay_after_restart(self):
        ledger=r.Ledger(self.path);ledger.consume(self.body,self.verify());ledger.finish('TEST_1',True)
        with self.assertRaisesRegex(r.Blocked,'REPLAY'):r.Ledger(self.path).consume(self.body,self.verify())
    def test_concurrent_consume(self):
        r.Ledger(self.path);digest=self.verify()
        def attempt(_):
            try:r.Ledger(self.path).consume(self.body,digest);return True
            except r.Blocked:return False
        with concurrent.futures.ThreadPoolExecutor(4) as pool:self.assertEqual(sum(pool.map(attempt,range(8))),1)
    def test_crash_consumed_no_replay(self):
        ledger=r.Ledger(self.path);digest=self.verify();code='import json,sys,os;from runtime import Ledger;Ledger(sys.argv[1]).consume(json.loads(sys.argv[2]),sys.argv[3]);os._exit(77)'
        cp=subprocess.run([sys.executable,'-B','-c',code,str(self.path),json.dumps(self.body),digest],cwd=pathlib.Path(r.__file__).parent,capture_output=True,timeout=10);self.assertEqual(cp.returncode,77,cp.stderr)
        self.assertEqual(ledger.status('TEST_1'),('CONSUMED',0,2))
        with self.assertRaisesRegex(r.Blocked,'REPLAY'):r.Ledger(self.path).consume(self.body,digest)
    def test_ledger_symlink(self):
        other=self.path.with_name('other');other.touch(mode=0o600);self.path.symlink_to(other)
        with self.assertRaises(OSError):r.Ledger(self.path)
    def test_ledger_mode(self):
        self.path.touch(mode=0o644);self.path.chmod(0o644)
        with self.assertRaisesRegex(r.Blocked,'LEDGER_FILE'):r.Ledger(self.path)
    def test_hardlink(self):
        self.path.touch(mode=0o600);os.link(self.path,self.path.with_name('other'))
        with self.assertRaisesRegex(r.Blocked,'LEDGER_FILE'):r.Ledger(self.path)
    def test_port_binding(self):
        ledger=r.Ledger(self.path)
        with self.assertRaisesRegex(r.Blocked,'FIXTURE_PORT'):r.ReferenceSession(self.body,self.sig(),self.reg,self.pin,ledger,12346)
        self.assertIsNone(ledger.status('TEST_1'))
    def test_concurrent_request_refused(self):
        ledger=r.Ledger(self.path)
        with fixture() as port:
            with self.session(ledger,port) as s:
                s.lock.acquire()
                try:
                    with self.assertRaisesRegex(r.Blocked,'CONCURRENCY_LIMIT'):s.request()
                finally:s.lock.release()
                self.assertTrue(s.request()['marker'])
        self.assertEqual(ledger.status('TEST_1'),('COMPLETE',1,2))
    def test_wrong_marker(self):
        class Wrong(Handler):
            def do_GET(self):self.send_response(200);self.send_header('Content-Length','1');self.end_headers();self.wfile.write(b'x')
        ledger=r.Ledger(self.path)
        with fixture(Wrong) as port:
            with self.assertRaisesRegex(r.Blocked,'FIXTURE_MARKER'):
                with self.session(ledger,port) as s:s.request()
        self.assertEqual(ledger.status('TEST_1'),('FAILED',1,2))
    def test_actual_http_timeout(self):
        class Slow(Handler):
            def do_GET(self):time.sleep(1.2)
        ledger=r.Ledger(self.path); self.body['max_seconds']=1
        with fixture(Slow) as port:
            with self.assertRaises(TimeoutError):
                with self.session(ledger,port) as s:s.request()
        self.assertEqual(ledger.status('TEST_1'),('FAILED',1,2))
    def test_sigkill_after_consume(self):
        ledger=r.Ledger(self.path);digest=self.verify();code='import json,sys,time;from runtime import Ledger;Ledger(sys.argv[1]).consume(json.loads(sys.argv[2]),sys.argv[3]);print("COMMITTED",flush=True);time.sleep(60)'
        with subprocess.Popen([sys.executable,'-B','-c',code,str(self.path),json.dumps(self.body),digest],cwd=pathlib.Path(r.__file__).parent,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
            try:
                import select
                self.assertTrue(select.select([p.stdout],[],[],5)[0]);self.assertEqual(p.stdout.readline(),b'COMMITTED\n');p.kill();self.assertEqual(p.wait(timeout=5),-9)
            finally:
                if p.poll() is None:p.kill();p.wait(timeout=5)
        self.assertEqual(ledger.status('TEST_1'),('CONSUMED',0,2))
        with self.assertRaisesRegex(r.Blocked,'REPLAY'):r.Ledger(self.path).consume(self.body,digest)
    def test_gate_never_opens(self):self.assertEqual(r.scanner_admission()['admission'],'BLOCKED')
if __name__=='__main__':unittest.main()
