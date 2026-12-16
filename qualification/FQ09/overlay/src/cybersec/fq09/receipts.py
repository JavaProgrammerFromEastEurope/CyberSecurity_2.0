"""Local synthetic transactional ledger; never a production trust authority."""
import sqlite3,json,hashlib
from contextlib import closing
from .replay import verify

def canonical(x): return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def digest(x): return hashlib.sha256(x).hexdigest()
def consume(path, args, *, mode='LOCAL_SYNTHETIC', boundary=None):
    if mode!='LOCAL_SYNTHETIC': raise ValueError('protected ledger unavailable')
    from .chain import inspect,link
    r=verify(**args)
    identifier=r['identifier']
    request=digest(b'FQ09-RECEIPT-REQUEST/1\0'+canonical(r)+args['replay_key']+args['signature'])
    with closing(sqlite3.connect(path,timeout=10,isolation_level=None)) as c:
        c.execute('PRAGMA synchronous=FULL')
        c.execute('CREATE TABLE IF NOT EXISTS receipts (identifier TEXT PRIMARY KEY NOT NULL, request TEXT NOT NULL, body BLOB NOT NULL, digest TEXT NOT NULL)')
        c.execute('BEGIN IMMEDIATE')
        try:
            c.execute('CREATE TABLE IF NOT EXISTS receipt_chain (seq INTEGER PRIMARY KEY, identifier TEXT UNIQUE NOT NULL, previous TEXT NOT NULL, head TEXT NOT NULL)')
            seq,head=inspect(c)
            row=c.execute('SELECT request,body,digest FROM receipts WHERE identifier=?',(identifier,)).fetchone()
            body=canonical({**r,'schema':'FQ09-RECEIPT/1','request_sha256':request,'consumption':'LOCAL_SQLITE_COMMITTED','protected_storage':'NOT_ESTABLISHED','production':'BLOCKED/NO-GO'})
            pin=digest(b'FQ09-RECEIPT/1\0'+body)
            if row is not None:
                if row!=(request,body,pin): raise ValueError('receipt conflict or corruption')
            else:
                c.execute('INSERT INTO receipts VALUES (?,?,?,?)',(identifier,request,body,pin))
                c.execute('INSERT INTO receipt_chain VALUES (?,?,?,?)',(seq+1,identifier,head,link(seq+1,head,identifier,pin)))
            if boundary: boundary('before_commit')
            c.execute('COMMIT')
            if boundary: boundary('after_commit')
            return {**json.loads(body),'receipt_sha256':pin}
        except BaseException:
            if c.in_transaction: c.execute('ROLLBACK')
            raise
