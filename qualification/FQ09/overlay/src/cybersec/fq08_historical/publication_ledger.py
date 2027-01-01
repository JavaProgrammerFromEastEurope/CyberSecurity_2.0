"""Local offline publication ledger. Dedicated trusted directory, cooperating writers only."""
import hashlib,json,os,re,tempfile
from pathlib import Path
from . import report_publication as pub
from .pdf_reports import write_pdf_report,verify_pdf_manifest

def atomic(path,obj):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.ledger-')
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(obj,f,sort_keys=True); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path); pub.syncdir(path.parent)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def load(path):
    def unique(items):
        result={}
        for k,v in items:
            if k in result: raise ValueError('duplicate ledger key')
            result[k]=v
        return result
    obj=json.loads(path.read_text(),object_pairs_hook=unique)
    if not isinstance(obj,dict): raise ValueError('invalid ledger')
    return obj

def _state(root, verify_committed):
    path=root/'ledger.json'
    if not path.exists():
        if (root/'current.json').exists() or list(root.glob('generation-*')): raise ValueError('nonempty uncommissioned directory')
        return {'current':None,'operations':{}}
    if (root/'current.json').exists(): raise ValueError('mixed publication protocols')
    s=load(path)
    if set(s)!={'current','operations'} or not isinstance(s['operations'],dict): raise ValueError('invalid ledger schema')
    for key,r in s['operations'].items():
        if not re.fullmatch('[a-zA-Z0-9_-]{1,80}',key) or not isinstance(r,dict) or set(r) not in ({'digest','generation','status'}, {'digest','generation','status','binding'}) or r['generation']!='generation-'+key or not isinstance(r['digest'],str) or not re.fullmatch('[0-9a-f]{64}',r['digest']) or r['status'] not in ('PREPARED','COMMITTED','CANCELLED'): raise ValueError('invalid receipt')
        if 'binding' in r:
            b=r['binding']
            if not isinstance(b,dict) or set(b)!={'pdf','manifest'} or any(not isinstance(v,str) or not re.fullmatch('[0-9a-f]{64}',v) for v in b.values()): raise ValueError('invalid binding')
        if verify_committed and r['status']=='COMMITTED': pair(root,r)
    if s['current'] is not None and (not isinstance(s['current'],str) or s['current'] not in s['operations'] or s['operations'][s['current']]['status']!='COMMITTED'): raise ValueError('invalid current')
    return s

def state(root):
    return _state(root, True)

def diagnostic_state(root):
    return _state(root, False)

def pair(root,r):
    p=root/r['generation']/'report.pdf'; m=p.with_suffix('.pdf.manifest.json')
    if not verify_pdf_manifest(p,m): raise ValueError('invalid report pair')
    if 'binding' in r and r['binding']!=hash_pair(p,m): raise ValueError('report binding mismatch')
    return p,m

def hash_pair(p,m):
    return {'pdf':hashlib.sha256(p.read_bytes()).hexdigest(),'manifest':hashlib.sha256(m.read_bytes()).hexdigest()}

def durable_pair(root,r):
    p,m=pair(root,r)
    for path in (p,m):
        with path.open('rb') as f: os.fsync(f.fileno())
    pub.syncdir(p.parent); pub.syncdir(root)
    return p,m

def commit(root,s,r,operation_id):
    r['status']='COMMITTED'; s['current']=operation_id
    try: atomic(root/'ledger.json',s)
    except OSError as e: raise pub.PublicationUncertain(operation_id) from e

def complete_prepared(root,operation_id,expected_digest,expected_binding):
    """Complete only an already durably bound pair; never adopt unbound files."""
    root=Path(root)
    with pub.locked(root):
        s=state(root); r=s['operations'].get(operation_id)
        if r is None or r['digest']!=expected_digest or 'binding' not in r or r['binding']!=expected_binding or r['status']=='CANCELLED': raise ValueError('completion identity mismatch')
        p,m=durable_pair(root,r)
        if r['status']=='COMMITTED':
            pub.syncdir(root); return p,m
        commit(root,s,r,operation_id)
        return p,m

def recover(root):
    root=Path(root)
    with pub.locked(root):
        s=state(root)
        if (root/'ledger.json').exists():
            with (root/'ledger.json').open('rb') as f: os.fsync(f.fileno())
            pub.syncdir(root)
        return s

def publish(data,root,operation_id,**kwargs):
    if not isinstance(operation_id,str) or not re.fullmatch('[a-zA-Z0-9_-]{1,80}',operation_id): raise ValueError('invalid operation id')
    digest=hashlib.sha256(json.dumps([data,kwargs],sort_keys=True,allow_nan=False).encode()).hexdigest()
    root=Path(root); root.mkdir(exist_ok=True,parents=True)
    with pub.locked(root):
        pub.syncdir(root.parent); s=state(root); ops=s['operations']; r=ops.get(operation_id)
        if r is not None:
            if r['digest']!=digest: raise ValueError('operation conflict')
            if r['status']=='COMMITTED':
                pub.syncdir(root); return pair(root,r)
            raise ValueError('prepared operation requires review; retained')
        r={'digest':digest,'generation':'generation-'+operation_id,'status':'PREPARED'}; ops[operation_id]=r
        atomic(root/'ledger.json',s)
        g=root/r['generation']; g.mkdir(); p,m=write_pdf_report(data,g/'report.pdf',**kwargs)
        p,m=durable_pair(root,r)
        r['binding']=hash_pair(p,m)
        try: atomic(root/'ledger.json',s)
        except OSError as e: raise pub.PublicationUncertain(operation_id) from e
        commit(root,s,r,operation_id)
        return p,m


def cancel_prepared(root,operation_id,expected_digest):
    """Explicit cancellation; retain all generation files and operation identity."""
    root=Path(root)
    with pub.locked(root):
        s=state(root)
        r=s['operations'].get(operation_id)
        if r is None or r['digest']!=expected_digest:
            raise ValueError('operation identity mismatch')
        if r['status']=='COMMITTED': raise ValueError('already committed')
        if r['status']=='CANCELLED':
            pub.syncdir(root)
            return s
        r['status']='CANCELLED'
        try: atomic(root/'ledger.json',s)
        except OSError as e: raise pub.PublicationUncertain(operation_id) from e
        return s
