import concurrent.futures, pathlib, socket, tempfile, time, unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import meter as m, reference_runtime as r

class MeterTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.ledger=r.Ledger(pathlib.Path(t.name)/'ledger')
        self.s=m.listen();self.addCleanup(self.s.close);self.port=self.s.getsockname()[1]
        self.keys={k:Ed25519PrivateKey.generate() for k in ('requester','reviewer')};self.registry={'schema':'reference-ed25519-v1','keys':{k:{'role':k,'public_key':v.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex(),'enabled':True} for k,v in self.keys.items()}};self.pin=r.sha(r.canonical(self.registry));now=r.utc_now();self.body={'schema':'day04-reference-v1','mode':'REFERENCE_ONLY','fixture':r.FIXTURE,'baseline_sha256':r.BASE,'approval_id':'METER_TEST','requester':'requester','reviewer':'reviewer','issued':now-1,'expires':now+120,'pid_budget':384,'max_requests':1,'max_seconds':2,'fixture_port':self.port}
    def sig(self):return {k:v.sign(r.DOMAIN+k.encode()+b'\0'+r.canonical(self.body)).hex() for k,v in self.keys.items()}
    def build(self,signatures=None):return m.Meter(self.s,self.body,self.sig() if signatures is None else signatures,self.registry,self.pin,self.ledger)
    def start(self,a):
        ex=concurrent.futures.ThreadPoolExecutor(1);self.addCleanup(ex.shutdown);f=ex.submit(a.run)
        # SO_ACCEPTCONN observed without consuming a request.
        until=time.monotonic()+1
        while self.s.fileno()>=0 and not self.s.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN):
            if time.monotonic()>until:self.fail('listen timeout')
            time.sleep(.005)
        return f
    def request(self,a,line='GET / HTTP/1.1',token=None,host=None,extra='',body=''):
        raw=f'{line}\r\nHost: {host or f"127.0.0.1:{self.port}"}\r\nAuthorization: Bearer {a.token if token is None else token}\r\n{extra}\r\n{body}'.encode()
        with socket.create_connection(('127.0.0.1',self.port),timeout=3) as c:
            c.sendall(raw);out=b''
            try:
                while True:
                    b=c.recv(4096)
                    if not b:break
                    out+=b
            except ConnectionResetError:pass
            return out
    def case(self,**kwargs):
        a=self.build();f=self.start(a);out=self.request(a,**kwargs);return a,f.result(4),out
    def test_get_budget(self):
        a,res,out=self.case();self.assertIn(m.MARKER,out);self.assertEqual(res['served'],1);self.assertEqual(self.ledger.status(a.id),('COMPLETE',1,1))
        with self.assertRaises(OSError):socket.create_connection(('127.0.0.1',self.port),timeout=.2)
    def test_head(self):
        _,res,out=self.case(line='HEAD / HTTP/1.1');self.assertTrue(out.endswith(b'\r\n\r\n'));self.assertEqual(res['served'],1)
    def test_two_requests(self):
        self.body['max_requests']=2;a=self.build();f=self.start(a);self.assertIn(m.MARKER,self.request(a));self.assertIn(m.MARKER,self.request(a));self.assertEqual(f.result(4)['attempts'],2)
    def rejected(self,**kw):
        a,res,out=self.case(**kw);self.assertEqual(out,b'');self.assertEqual(res['served'],0);self.assertEqual(res['rejected'],1);self.assertEqual(self.ledger.status(a.id),('FAILED',1,1))
    def test_wrong_token(self):self.rejected(token='wrong')
    def test_host(self):self.rejected(host='example.test')
    def test_absolute(self):self.rejected(line='GET http://example.test/ HTTP/1.1')
    def test_post(self):self.rejected(line='POST / HTTP/1.1')
    def test_path(self):self.rejected(line='GET /other HTTP/1.1')
    def test_query(self):self.rejected(line='GET /?x=1 HTTP/1.1')
    def test_header(self):self.rejected(extra='Transfer-Encoding: chunked\r\n')
    def test_duplicate(self):self.rejected(extra=f'Host: 127.0.0.1:{self.port}\r\n')
    def test_body(self):self.rejected(body='extra')
    def test_invalid_signature(self):
        sig=self.sig();sig['reviewer']='0'*128
        with self.assertRaisesRegex(r.Blocked,'SIGNATURE_INVALID'):self.build(sig)
        self.assertIsNone(self.ledger.status(self.body['approval_id']))
    def test_wrong_pid(self):
        self.body['pid_budget']=256
        with self.assertRaisesRegex(r.Blocked,'PID_POLICY'):self.build()
    def test_expired(self):
        self.body['expires']=r.utc_now()-1
        with self.assertRaisesRegex(r.Blocked,'EXPIRY'):self.build()
    def test_scope_port(self):
        self.body['fixture_port']=1
        with self.assertRaisesRegex(r.Blocked,'LOOPBACK_BINDING'):self.build()
    def test_replay(self):
        a=self.build()
        with self.assertRaisesRegex(r.Blocked,'REPLAY'):self.build()
        f=self.start(a);self.request(a);f.result(4)
    def test_absolute_timeout(self):
        self.body['max_seconds']=1;a=self.build();f=self.start(a);started=time.monotonic()
        with socket.create_connection(('127.0.0.1',self.port),timeout=2) as c:
            for i in range(12):
                try:c.sendall(b'x')
                except OSError:break
                if f.done():break
                time.sleep(.12)
        res=f.result(3);self.assertLess(time.monotonic()-started,2.0);self.assertEqual(res['served'],0);self.assertEqual(self.ledger.status(a.id),('FAILED',1,1))
    def test_idle_deadline(self):
        self.body['max_seconds']=1;a=self.build();res=self.start(a).result(3);self.assertEqual(res['attempts'],0);self.assertEqual(self.ledger.status(a.id),('FAILED',0,1))
    def test_single_consumer(self):
        a=self.build();f=self.start(a)
        with self.assertRaisesRegex(r.Blocked,'CONCURRENT_RUN'):a.run()
        self.request(a);f.result(4)
    def test_gate(self):
        d=m.admission();self.assertEqual(d['lab_admission'],'BLOCKED');self.assertEqual(d['active_scan'],'NOT_RUN');self.assertEqual(d['day03_matrix'],'1/12')
if __name__=='__main__':unittest.main()
