"""Inbound, signed, metered static fixture. No scanner execution or proxy.
Reference/test authority only; never grants ZAP or Nuclei admission.
"""
import hmac, secrets, socket, time, threading
import reference_runtime as ref

MARKER=b'DAY04-REFERENCE-OK\n'

def admission():
    return {'wp10':'REFERENCE_INGRESS_ONLY','wp12':'BASELINE_RECEIPTS_ONLY',
            'day03_matrix':'1/12','active_scan':'NOT_RUN','general_scanner_admission':'BLOCKED',
            'lab_admission':'BLOCKED','production':'BLOCKED/NO-GO','day05':'NOT_OPENED','stage71':'NOT_OPENED',
            'blockers':['DAY03_MATRIX_INCOMPLETE','INDEPENDENT_AUTHORITY_PENDING','SCANNER_RUNTIME_ENFORCEMENT_PENDING','FULL_HISTORICAL_REGRESSION_PENDING']}

def listen():
    s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    try:s.bind(('127.0.0.1',0));return s
    except BaseException:s.close();raise

class Meter:
    """One accepted connection costs one durable reservation, before parsing.
    Only serves constant bytes. No external URL, upstream, redirect or command.
    Single consumer. Test signatures are not production authority.
    """
    def __init__(self,sock,body,signatures,registry,pin,ledger):
        ref.require(sock.family==socket.AF_INET and sock.type==socket.SOCK_STREAM,'SOCKET_TYPE')
        host,port=sock.getsockname();ref.require(host=='127.0.0.1' and body.get('fixture_port')==port,'LOOPBACK_BINDING')
        ref.require(sock.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)==0,'PRELISTEN_FORBIDDEN')
        now=ref.utc_now();digest=ref.verify_approval(body,signatures,registry,pin,now)
        self.sock=sock;self.id=body['approval_id'];self.ledger=ledger;self.limit=body['max_requests'];self.port=port
        self.expiry=body['expires'];self.deadline=time.monotonic()+min(body['max_seconds'],self.expiry-now)
        self.token=secrets.token_hex(32);self.attempts=0;self.served=0;self.rejected=0;self.reason='NOT_RUN';self.lock=threading.Lock();self.done=False
        ledger.consume(body,digest)
    def remaining(self):
        left=min(self.deadline-time.monotonic(),self.expiry-time.time());ref.require(left>0,'DEADLINE');return left
    def read(self,c):
        b=b''
        while b'\r\n\r\n' not in b:
            c.settimeout(self.remaining());piece=c.recv(min(1024,4097-len(b)));ref.require(piece and len(b)+len(piece)<=4096,'HEADER_LIMIT_OR_EOF');b+=piece
        ref.require(b.endswith(b'\r\n\r\n') and b.count(b'\r\n\r\n')==1,'BODY_OR_PIPELINE')
        try: lines=b[:-4].decode('ascii').split('\r\n')
        except UnicodeError as e:raise ref.Blocked('HEADER_ENCODING') from e
        ref.require(lines[0] in ('GET / HTTP/1.1','HEAD / HTTP/1.1'),'SCOPE')
        hdr={}
        for line in lines[1:]:
            k,sep,v=line.partition(':');k=k.lower();ref.require(sep and k in ('host','authorization','connection') and k not in hdr,'HEADER_POLICY');hdr[k]=v.strip()
        ref.require(hdr.get('host')==f'127.0.0.1:{self.port}' and hdr.get('connection','close').lower()=='close','HOST_OR_CONNECTION')
        ref.require(hmac.compare_digest(hdr.get('authorization',''),'Bearer '+self.token),'AUTHORIZATION')
        return lines[0].startswith('HEAD')
    def run(self):
        ref.require(self.lock.acquire(False),'CONCURRENT_RUN')
        try:
            ref.require(not self.done,'SESSION_CLOSED');success=False
            try:
                self.remaining();self.sock.listen(1)
                while self.attempts<self.limit:
                    self.sock.settimeout(self.remaining())
                    with self.sock.accept()[0] as c:
                        self.remaining();self.ledger.reserve(self.id);self.attempts+=1
                        try:
                            head=self.read(c);c.settimeout(self.remaining())
                            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: '+str(len(MARKER)).encode()+b'\r\n\r\n'+(b'' if head else MARKER))
                            self.remaining();self.served+=1
                        except (ref.Blocked,OSError) as e:
                            self.rejected+=1;self.reason=str(e);break
                else:self.reason='BUDGET_EXHAUSTED';success=self.rejected==0 and self.served==self.limit
            except (ref.Blocked,OSError) as e:self.reason=str(e)
            finally:
                self.done=True;self.sock.close();self.ledger.finish(self.id,success)
            return {'classification':'REFERENCE_INGRESS_ONLY','attempts':self.attempts,'served':self.served,'rejected':self.rejected,'reason':self.reason,'pid_policy':384,'pid_os_enforcement':'NOT_VERIFIED','active_scan':'NOT_RUN','lab_admission':'BLOCKED'}
        finally:self.lock.release()
