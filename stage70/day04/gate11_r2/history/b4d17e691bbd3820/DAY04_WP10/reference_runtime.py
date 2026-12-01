"""DAY04 reference runtime: signed approvals + one-use ledger + metered loopback fixture.
No ZAP/Nuclei invocation. No public target or production admission.
"""
from __future__ import annotations
import hashlib
import http.client
import json
import os
import re
import sqlite3
import stat
import threading
import time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

BASE='4ce8246ed63257a1646ce23c7be8afcf883b78aee57564be7e0af23a01a85d81'
FIXTURE='DAY04_LOOPBACK_FIXTURE_V1'
DOMAIN=b'cybersecurity-day04-reference-approval-v1\x00'

class Blocked(ValueError): pass

def require(ok, code):
    if not ok: raise Blocked(code)

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')

def sha(raw): return hashlib.sha256(raw).hexdigest()

def utc_now(): return int(time.time())

def verify_approval(body,signatures,registry,registry_pin,now):
    """Trust pin must originate outside the request. This is reference-only authority."""
    require(type(registry_pin) is str and sha(canonical(registry))==registry_pin,'REGISTRY_PIN')
    require(type(registry) is dict and set(registry)=={'schema','keys'} and registry['schema']=='reference-ed25519-v1','REGISTRY_SCHEMA')
    keys=registry['keys']; require(type(keys) is dict and 2<=len(keys)<=32,'REGISTRY_KEYS')
    fields={'schema','mode','fixture','baseline_sha256','approval_id','requester','reviewer','issued','expires','pid_budget','max_requests','max_seconds','fixture_port'}
    require(type(body) is dict and set(body)==fields,'APPROVAL_FIELDS')
    require(body['schema']=='day04-reference-v1' and body['mode']=='REFERENCE_ONLY' and body['fixture']==FIXTURE and body['baseline_sha256']==BASE,'APPROVAL_SCOPE')
    for key in ('approval_id','requester','reviewer'):
        require(type(body[key]) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,64}',body[key]) is not None,'APPROVAL_ID')
    require(body['requester'].casefold()!=body['reviewer'].casefold(),'SEPARATION')
    require(type(now) is int and type(body['issued']) is int and type(body['expires']) is int and body['issued']<=now<body['expires'] and 0<body['expires']-body['issued']<=900,'EXPIRY')
    require(type(body['pid_budget']) is int and body['pid_budget']==384,'PID_POLICY')
    for k,lim in [('max_requests',100),('max_seconds',60),('fixture_port',65535)]:require(type(body[k]) is int and 1<=body[k]<=lim,'LIMIT_'+k)
    require(type(signatures) is dict and set(signatures)=={'requester','reviewer'},'SIGNATURE_FIELDS')
    seen=set()
    for role in ('requester','reviewer'):
        entry=keys.get(body[role]); require(type(entry) is dict and set(entry)=={'role','public_key','enabled'} and entry['role']==role and entry['enabled'] is True,'KEY_ROLE')
        key=entry['public_key']; sig=signatures[role]
        require(type(key) is str and re.fullmatch(r'[a-f0-9]{64}',key) is not None and key not in seen,'KEY_IDENTITY')
        require(type(sig) is str and re.fullmatch(r'[a-f0-9]{128}',sig) is not None,'SIGNATURE_ENCODING')
        seen.add(key)
        try:Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(sig),DOMAIN+role.encode()+b'\x00'+canonical(body))
        except (InvalidSignature,ValueError) as e:raise Blocked('SIGNATURE_INVALID') from e
    return sha(canonical(body))

class Ledger:
    """Atomic consumption across processes. Local database, not an anti-rollback root."""
    def __init__(self,path):
        self.path=Path(path); parent=self.path.parent
        s=parent.stat();require(parent.is_dir() and not parent.is_symlink() and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,'LEDGER_PARENT')
        fd=os.open(self.path,os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR|os.O_NONBLOCK,0o600)
        try:
            s=os.fstat(fd);require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'LEDGER_FILE')
        finally:os.close(fd)
        self._tx(lambda c:c.execute('CREATE TABLE IF NOT EXISTS permits(id TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL, state TEXT NOT NULL, requests INTEGER NOT NULL, cap INTEGER NOT NULL)'))
    def _tx(self,fn):
        c=sqlite3.connect(str(self.path),timeout=3,isolation_level=None)
        try:
            c.execute('PRAGMA synchronous=FULL');c.execute('BEGIN IMMEDIATE');r=fn(c);c.commit();return r
        except BaseException:c.rollback();raise
        finally:c.close()
    def consume(self,body,digest):
        try:self._tx(lambda c:c.execute('INSERT INTO permits VALUES(?,?,\'CONSUMED\',0,?)',(body['approval_id'],digest,body['max_requests'])))
        except sqlite3.IntegrityError as e:raise Blocked('REPLAY') from e
    def reserve(self,approval_id):
        def op(c):
            r=c.execute("UPDATE permits SET requests=requests+1 WHERE id=? AND state='CONSUMED' AND requests<cap",(approval_id,));require(r.rowcount==1,'REQUEST_BUDGET_OR_STATE')
        self._tx(op)
    def finish(self,approval_id,success):
        def op(c):
            r=c.execute("UPDATE permits SET state=? WHERE id=? AND state='CONSUMED'",('COMPLETE' if success else 'FAILED',approval_id));require(r.rowcount==1,'FINISH_STATE')
        self._tx(op)
    def status(self,approval_id):
        return self._tx(lambda c:c.execute('SELECT state,requests,cap FROM permits WHERE id=?',(approval_id,)).fetchone())

class ReferenceSession:
    """Enforce per-operation budget and expiry for only an internally constructed fixture.
    No arbitrary URL, redirects, proxy, shell or scanner invocation.
    """
    def __init__(self,body,signatures,registry,pin,ledger,port):
        require(type(port) is int and 1<=port<=65535 and type(body) is dict and body.get('fixture_port')==port,'FIXTURE_PORT')
        now=utc_now();digest=verify_approval(body,signatures,registry,pin,now)
        # Copy scalar fields so later caller mutations cannot change the approved bounds.
        self.id=body['approval_id'];self.expiry=body['expires'];self.deadline=time.monotonic()+min(body['max_seconds'],body['expires']-now)
        self.ledger=ledger;self.port=port;self.lock=threading.Lock();self.closed=False;self.failed=False
        ledger.consume(body,digest)
    def remaining(self):
        require(utc_now()<self.expiry,'SESSION_EXPIRED');r=self.deadline-time.monotonic();require(r>0,'SESSION_DEADLINE');return r
    def request(self,method='GET',path='/'):
        require(self.lock.acquire(blocking=False),'CONCURRENCY_LIMIT')
        try:
            require(not self.closed and not self.failed,'SESSION_CLOSED')
            require(method in ('GET','HEAD') and path=='/','REFERENCE_SCOPE')
            self.remaining(); self.ledger.reserve(self.id); timeout=min(2.0,self.remaining())
            c=http.client.HTTPConnection('127.0.0.1',self.port,timeout=timeout)
            try:
                c.request(method,path,headers={'Connection':'close','Accept':'text/plain'})
                r=c.getresponse();require(r.status==200,'HTTP_STATUS')
                raw=r.read(4097);require(len(raw)<=4096,'RESPONSE_LIMIT');self.remaining()
                require(method=='HEAD' or raw==b'DAY04-REFERENCE-OK\n','FIXTURE_MARKER')
                return {'status':r.status,'marker':raw==b'DAY04-REFERENCE-OK\n','response_sha256':sha(raw),'classification':'REFERENCE_FIXTURE_ONLY'}
            finally:c.close()
        except BaseException:self.failed=True;raise
        finally:self.lock.release()
    def close(self,success):
        with self.lock:
            require(not self.closed,'SESSION_CLOSED');self.ledger.finish(self.id,success is True and not self.failed);self.closed=True
    def __enter__(self):return self
    def __exit__(self,typ,val,tb):self.close(typ is None)

# Production/lab gate deliberately has no release path in this build.
def scanner_admission():
    return {'active_scan':'NOT_RUN','nuclei':'NOT_RUN','admission':'BLOCKED','production':'BLOCKED/NO-GO','stage71':'NOT_OPENED','reason':'DAY03_MATRIX_AND_INDEPENDENT_RUNTIME_ACCEPTANCE_PENDING'}
