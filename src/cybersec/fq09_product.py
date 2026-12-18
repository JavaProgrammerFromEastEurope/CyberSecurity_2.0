"""Read-only qualification of a signed request AND its exact committed receipt."""
import json, os, hashlib, re, sqlite3, subprocess
from pathlib import Path
from contextlib import closing
from .fq09 import replay, chain
from .fq09.receipts import canonical, digest
from .fq09.verifier import Context
from .fq09_contract import validate, project
from .fq09_paths import guard
from .fq09_vfs import read_connection


def _pairs(pairs):
    out = {}
    for k,v in pairs:
        if k in out: raise ValueError('duplicate key')
        out[k]=v
    return out


def _decode(x):
    if type(x) is dict:
        if set(x)=={'hex'}:
            h=x['hex']
            if type(h) is not str or not re.fullmatch(r'(?:[0-9a-f]{2})*',h): raise ValueError('hex')
            return bytes.fromhex(h)
        return {k:_decode(v) for k,v in x.items()}
    if type(x) is list: return tuple(_decode(v) for v in x)
    if type(x) in (str,int): return x
    raise ValueError('unsupported value')


def _base(result):
    return {'schema':'FQ09-PRODUCT/1','result':result,'scope':'LOCAL_SYNTHETIC','production':'BLOCKED/NO-GO','independent_trust':'NOT_ESTABLISHED'}


def _bound(path, expected, verified, args):
    identifier=verified['identifier']
    request=digest(b'FQ09-RECEIPT-REQUEST/1\0'+canonical(verified)+args['replay_key']+args['signature'])
    body=canonical({**verified,'schema':'FQ09-RECEIPT/1','request_sha256':request,'consumption':'LOCAL_SQLITE_COMMITTED','protected_storage':'NOT_ESTABLISHED','production':'BLOCKED/NO-GO'})
    pin=digest(b'FQ09-RECEIPT/1\0'+body)
    with read_connection(path) as (c,check):
        c.execute('BEGIN')
        actual=chain.inspect(c)
        if actual!=expected: raise ValueError('pinned head mismatch')
        row=c.execute('SELECT request,body,digest FROM receipts WHERE identifier=?',(identifier,)).fetchone()
        if row!=(request,body,pin): raise ValueError('request not bound to exact receipt')
        link=c.execute('SELECT seq,previous,head FROM receipt_chain WHERE identifier=?',(identifier,)).fetchone()
        if not link or link[2]!=chain.link(link[0],link[1],identifier,pin): raise ValueError('receipt not chained')
        check()
        return ({'schema':'FQ09-CHAIN/1','count':actual[0],'head':actual[1],'anchor':'NOT_ESTABLISHED','production':'BLOCKED/NO-GO'},
                {'identifier':identifier,'request_sha256':request,'receipt_sha256':pin,'sequence':link[0],'link_sha256':link[2]})


def _review():
    try:
        pin=os.environ['CYBERSEC_FQ09_BUNDLE_SHA256']
        with guard(os.environ['CYBERSEC_FQ09_BUNDLE']) as (_,fd,check):
            with os.fdopen(os.dup(fd),'rb') as stream: raw=stream.read(1048577)
        if len(raw)>1048576 or hashlib.sha256(raw).hexdigest()!=pin: raise ValueError('bundle pin')
        obj=json.loads(raw,object_pairs_hook=_pairs)
        if type(obj) is not dict or set(obj)!={'schema','replay','head'} or obj['schema']!='FQ09-PRODUCT/1': raise ValueError('schema')
        args=_decode(obj['replay'])
        if type(args) is not dict or set(args)!={'rollback_args','identifier','consumed','registry_pin','replay_key','key_pin','signature'}: raise ValueError('replay fields')
        t=args['rollback_args']['state_args']['time_args']; t['context']=Context(**t['context'])
        head=obj['head']
        if type(head) is not list or len(head)!=2 or type(head[0]) is not int or head[0]<1 or type(head[1]) is not str or not re.fullmatch('[0-9a-f]{64}',head[1]): raise ValueError('head')
        verified=replay.verify(**args)
        reconciled,binding=_bound(os.environ['CYBERSEC_FQ09_LEDGER'],tuple(head),verified,args)
        result={**_base('PASS'),'verification':verified,'chain':reconciled,'bundle_sha256':pin,'receipt_binding':binding}
        validate(result)
        return result
    except (OSError,ValueError,TypeError,KeyError,AttributeError,sqlite3.Error,OverflowError,RecursionError,subprocess.TimeoutExpired):
        return _base('DENIED')


def review_configured(version='r2'):
    return project(_review(),version)


def report_review():
    """Never silently omit a requested strict qualification from a report.

    Unconfigured diagnostic reports keep their historical output. An explicit
    strict/invalid mode or any partial FQ09 configuration must show denial
    instead of removing the qualification section. Wire schema stays R2.
    """
    keys=('CYBERSEC_FQ09_BUNDLE','CYBERSEC_FQ09_BUNDLE_SHA256','CYBERSEC_FQ09_LEDGER')
    if not any(k in os.environ for k in keys) and os.environ.get('CYBERSEC_FQ09_VFS_MODE','diagnostic')=='diagnostic':
        return None
    return review_configured()
