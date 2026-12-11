import json, os, pathlib, socket, tempfile, threading, unittest
from unittest.mock import patch
import service_ipc as s
class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.a=s.Identity(10,100,100,1,'day04-authority-test (enforce)');self.b=s.Identity(11,101,101,2,'day04-worker-test (enforce)')
    def test_identity_root(self):
        with self.assertRaises(s.Denied):s.Identity(10,0,100,1,self.a.label)
    def test_identity_unconfined(self):
        with self.assertRaises(s.Denied):s.Identity(10,100,100,1,'unconfined')
    def test_distinct(self):s.distinct(self.a,self.b)
    def test_same_uid(self):
        with self.assertRaises(s.Denied):s.distinct(self.a,s.Identity(11,100,101,2,self.b.label))
    def test_same_label(self):
        with self.assertRaises(s.Denied):s.distinct(self.a,s.Identity(11,101,101,2,self.a.label))
    def test_replay(self):
        with self.assertRaises(s.Denied):s.validate_request({'operation':'DIAGNOSTIC_PING','nonce':'old'},'new')
    def test_no_scanner(self):
        with self.assertRaises(s.Denied):s.validate_request({'operation':'SCAN','nonce':'n'},'n')
    def test_extra_key(self):
        with self.assertRaises(s.Denied):s.validate_request({'operation':'DIAGNOSTIC_PING','nonce':'n','target':'x'},'n')
    def test_socketpair_credentials(self):
        a,b=socket.socketpair()
        with a,b:
            with self.assertRaises(s.Denied):s.peer_guard(a,self.a)
    def test_duplicate_json(self):
        a,b=socket.socketpair()
        with a,b:
            b.sendall(b'{"nonce":1,"nonce":2}\n')
            with self.assertRaises(s.Denied):s.recv_frame(a)
    def test_frame_limit(self):
        a,b=socket.socketpair()
        with a,b:
            b.sendall(b'a'*1025+b'\n')
            with self.assertRaises(s.Denied):s.recv_frame(a)
    def test_eof(self):
        a,b=socket.socketpair();b.close()
        with a:
            with self.assertRaises(s.Denied):s.recv_frame(a)
    def test_fixture_exchange(self):
        # Mocked MAC checks only; transport actually exchanges bytes over AF_UNIX.
        a,b=socket.socketpair();results=[];errors=[]
        def worker():
            try:
                with a:results.append(s.exchange_server(a,self.b))
            except Exception as e:errors.append(e)
        with patch.object(s,'peer_guard'):
            t=threading.Thread(target=worker);t.start()
            with b:
                n=s.recv_frame(b)['challenge'];s.send_frame(b,{'operation':'DIAGNOSTIC_PING','nonce':n});reply=s.recv_frame(b)
            t.join(3)
        self.assertFalse(t.is_alive());self.assertEqual(errors,[]);self.assertEqual(results,[reply]);self.assertEqual(reply['scanner_starts'],0);self.assertEqual(reply['production'],'BLOCKED/NO-GO')
    def test_directory_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'link';p.symlink_to(d)
            with self.assertRaises(s.Denied):s.dir_identity(p,os.geteuid())
    def test_regular_socket_substitution(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'file';p.write_text('x');p.chmod(0o660)
            with self.assertRaises(s.Denied):s.endpoint_identity(p,os.geteuid())
    def test_bad_path(self):
        with self.assertRaises(s.Denied):
            with s.ServiceEndpoint('/tmp/diagnostic.sock',100):pass
    def test_manager_rejects_nonexistent(self):
        missing=s.Identity(2147483647,100,100,1,self.a.label)
        with self.assertRaises((s.Denied,OSError)):s.manager_guard(missing)
    def test_real_environment_refuses_untrusted_self(self):
        with self.assertRaises((s.Denied,OSError,KeyError)):s.self_guard(self.a)
    def test_restart_nonce_not_reused(self):
        with patch.object(s,'peer_guard'):
            nonces=[]
            for _ in range(2):
                a,b=socket.socketpair();errors=[]
                def worker():
                    try:
                        with a:s.exchange_server(a,self.b)
                    except Exception as e:errors.append(e)
                t=threading.Thread(target=worker);t.start()
                with b:
                    n=s.recv_frame(b)['challenge'];nonces.append(n);s.send_frame(b,{'operation':'DIAGNOSTIC_PING','nonce':n});s.recv_frame(b)
                t.join(3);self.assertFalse(t.is_alive());self.assertEqual(errors,[])
            self.assertNotEqual(*nonces)
    def test_wrong_nonce_on_real_transport(self):
        a,b=socket.socketpair();errors=[]
        def worker():
            try:
                with a:s.exchange_server(a,self.b)
            except Exception as e:errors.append(e)
        with patch.object(s,'peer_guard'):
            t=threading.Thread(target=worker);t.start()
            with b:
                s.recv_frame(b);s.send_frame(b,{'operation':'DIAGNOSTIC_PING','nonce':'stale'});self.assertEqual(b.recv(1),b'')
            t.join(3)
        self.assertFalse(t.is_alive());self.assertEqual(len(errors),1);self.assertIsInstance(errors[0],s.Denied)
    def test_child_sigterm_cleanup(self):self.child_signal(15)
    def test_child_sigkill_cleanup(self):self.child_signal(9)
    def child_signal(self,sig):
        import signal, subprocess, sys
        a,b=socket.socketpair()
        with a,b:
            script='import socket,sys; s=socket.socket(fileno=int(sys.argv[1])); s.sendall(b"READY"); s.recv(1); s.close()'
            with subprocess.Popen([sys.executable,'-B','-c',script,str(b.fileno())],pass_fds=(b.fileno(),),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as p:
                b.close();a.settimeout(3)
                try:
                    self.assertEqual(a.recv(5),b'READY');p.send_signal(sig);self.assertEqual(p.wait(timeout=3),-sig);self.assertEqual(a.recv(1),b'')
                finally:
                    if p.poll() is None:p.kill();p.wait(timeout=3)
