"""One-shot reference authorization only. No scanner admission or execution."""
import hashlib,hmac,json,os,pathlib,socket,sqlite3,stat,struct,sys,time
P=pathlib.Path
GATE={'day03_matrix':'1/12','production':'BLOCKED/NO-GO','active_scan':'NOT_RUN','general_scanner_admission':'BLOCKED','day05':'NOT_OPENED','stage71':'NOT_OPENED','scanner_starts':0}
def require(ok,msg):
 if not ok:raise ValueError(msg)
def read_token(path):
 v=P(path).read_text().strip();require(len(v)==64 and all(c in '0123456789abcdef' for c in v),'TOKEN_FORMAT');return v
class Ledger:
 def __init__(self,path):
  self.path=P(path);st=self.path.parent.stat();require(st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700,'LEDGER_DIR')
  require(not self.path.is_symlink(),'LEDGER_LINK')
  if self.path.exists():
   s=self.path.stat();require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'LEDGER_FILE')
  self.db=sqlite3.connect(self.path,timeout=2,isolation_level=None);os.chmod(self.path,0o600)
  self.db.execute('PRAGMA synchronous=FULL');self.db.execute('CREATE TABLE IF NOT EXISTS used (id TEXT PRIMARY KEY, uid INTEGER NOT NULL)')
 def consume(self,token,uid):
  try:
   self.db.execute('BEGIN IMMEDIATE');self.db.execute('INSERT INTO used VALUES (?,?)',(hashlib.sha256(token.encode()).hexdigest(),uid));self.db.execute('COMMIT');return True
  except sqlite3.IntegrityError:
   self.db.execute('ROLLBACK');return False
  except Exception:
   if self.db.in_transaction:self.db.execute('ROLLBACK')
   raise
 def count(self):return self.db.execute('SELECT count(*) FROM used').fetchone()[0]
 def close(self):self.db.close()
def decide(req,uid,own,token,ledger):
 if type(uid) is not int or uid<=0 or uid==own:return 'DENY_PEER'
 if type(req) is not dict or set(req)!= {'op','token'} or type(req['token']) is not str:return 'DENY_SCHEMA'
 if req['op']!='REFERENCE_ONLY':return 'DENY_OPERATION'
 if not hmac.compare_digest(req['token'],token):return 'DENY_TOKEN'
 return 'REFERENCE_CONSUMED' if ledger.consume(token,uid) else 'DENY_REPLAY'
def recvline(sock):
 buf=b''
 while not buf.endswith(b'\n'):
  x=sock.recv(512)
  if not x or len(buf)+len(x)>2048:raise ValueError('FRAME')
  buf+=x
 require(buf.count(b'\n')==1,'FRAME')
 def unique(pairs):
  d={}
  for k,v in pairs:
   require(k not in d,'DUPLICATE_KEY');d[k]=v
  return d
 return json.loads(buf,object_pairs_hook=unique)
def serve(path,db,token,limit=5):
 require(os.geteuid()!=0,'AUTH_NONROOT');os.umask(0o077);ledger=Ledger(db);rows=[];bound=False
 try:
  with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
   s.bind(str(path));bound=True;os.chmod(path,0o666);s.listen(1);s.settimeout(15)
   for _ in range(limit):
    with s.accept()[0] as c:
     c.settimeout(2);pid,uid,gid=struct.unpack('3i',c.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));decision=decide(recvline(c),uid,os.geteuid(),token,ledger);rows.append({'uid':uid,'decision':decision});c.sendall(json.dumps({'decision':decision,'authority_uid':os.geteuid()}).encode()+b'\n')
   return {'authority_uid':os.geteuid(),'rows':rows,'ledger_count':ledger.count(),**GATE}
 finally:
  ledger.close()
  if bound:P(path).unlink(missing_ok=True)
def ask(path,op,token):
 with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
  s.settimeout(3);s.connect(str(path));_,peer,_=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));require(peer>0 and peer!=os.geteuid(),'AUTH_PEER');s.sendall(json.dumps({'op':op,'token':token}).encode()+b'\n');r=recvline(s);require(r.get('authority_uid')==peer,'AUTH_PEER_ID');return r
if __name__=='__main__':
 try:
  require(len(sys.argv)==4,'ARGS')
  if os.environ.get('DAY04_AUTH_SYSTEMD')=='1':
   import probe
   snap=probe.snapshot();print(json.dumps({'authority_preflight':snap},sort_keys=True),flush=True);probe.verify(snap,os.environ['DAY04_PROFILE'],os.environ['DAY04_HOST_NAMESPACE'])
  print(json.dumps(serve(P(sys.argv[1]),P(sys.argv[2]),read_token(sys.argv[3])),sort_keys=True),flush=True)
 except Exception as e:print(type(e).__name__+': '+str(e),file=sys.stderr);raise SystemExit(4)
