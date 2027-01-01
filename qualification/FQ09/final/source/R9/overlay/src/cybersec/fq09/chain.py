"""Offline receipt reconciliation. External head is a caller pin, not a protected anchor."""
import sqlite3,json
from contextlib import closing
from .receipts import canonical,digest
ZERO='0'*64
DOMAIN=b'FQ09-CHAIN/1\0'
def link(seq,previous,identifier,pin):
    return digest(DOMAIN+canonical([seq,previous,identifier,pin]))
def inspect(c):
    if c.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]: raise ValueError('SQLite integrity')
    rows=c.execute('SELECT seq,identifier,previous,head FROM receipt_chain ORDER BY seq').fetchall()
    receipts={r[0]:r[1:] for r in c.execute('SELECT identifier,request,body,digest FROM receipts')}
    head=ZERO
    for n,(seq,i,prev,h) in enumerate(rows,1):
        if seq!=n or prev!=head or i not in receipts: raise ValueError('gap/order/conflict')
        request,body,pin=receipts.pop(i)
        obj=json.loads(body)
        if canonical(obj)!=body or obj.get('identifier')!=i or obj.get('request_sha256')!=request or obj.get('schema')!='FQ09-RECEIPT/1' or obj.get('production')!='BLOCKED/NO-GO' or obj.get('protected_storage')!='NOT_ESTABLISHED' or digest(b'FQ09-RECEIPT/1\0'+body)!=pin: raise ValueError('receipt integrity')
        if h!=link(n,head,i,pin): raise ValueError('chain integrity')
        head=h
    if receipts: raise ValueError('unchained receipts')
    return len(rows),head

def reconcile(path,expected):
    from pathlib import Path
    if type(expected) is not tuple or len(expected)!=2 or type(expected[0]) is not int or expected[0]<0 or type(expected[1]) is not str or len(expected[1])!=64: raise ValueError('head required')
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)) as c:
        c.execute('BEGIN')
        actual=inspect(c)
        if actual!=expected: raise ValueError('pinned head mismatch')
        return {'schema':'FQ09-CHAIN/1','count':actual[0],'head':actual[1],'anchor':'NOT_ESTABLISHED','production':'BLOCKED/NO-GO'}
