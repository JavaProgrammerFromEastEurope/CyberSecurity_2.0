"""Separate offline ledger for synthetic evidence; trusted local administrator."""
import hashlib, json, sqlite3, re
from contextlib import closing, contextmanager
from .evidence_registry import reconcile

def sha(raw): return hashlib.sha256(raw).hexdigest()
class Ledger:
    def __init__(self,path):
        self.path=path
        with self.tx() as c:
            c.execute('CREATE TABLE IF NOT EXISTS ccl_approval(slot TEXT PRIMARY KEY, source TEXT NOT NULL, tests TEXT NOT NULL)')
            c.execute('CREATE TABLE IF NOT EXISTS ccl_receipt(slot TEXT NOT NULL REFERENCES ccl_approval(slot), digest TEXT NOT NULL UNIQUE, raw BLOB NOT NULL, PRIMARY KEY(slot,digest))')
    @contextmanager
    def tx(self):
        with closing(sqlite3.connect(self.path,timeout=15,isolation_level=None)) as c:
            c.execute('PRAGMA foreign_keys=ON'); c.execute('PRAGMA synchronous=FULL'); c.execute('BEGIN IMMEDIATE')
            try:
                yield c; c.commit()
            except BaseException:
                c.rollback(); raise
    def approve(self,slot,source,tests):
        if not isinstance(slot,str) or not slot or not re.fullmatch('[0-9a-f]{64}',source) or not tests or len(set(tests))!=len(tests) or any(not re.fullmatch(r'\w+',t) for t in tests): raise ValueError('approval')
        value=(source,json.dumps(sorted(tests)))
        with self.tx() as c:
            old=c.execute('SELECT source,tests FROM ccl_approval WHERE slot=?',(slot,)).fetchone()
            if old is not None and old!=value: raise ValueError('immutable approval')
            c.execute('INSERT OR IGNORE INTO ccl_approval VALUES(?,?,?)',(slot,*value))
    def derive(self,c,slot,raw,pin):
        if not isinstance(raw,bytes) or len(raw)>1000000 or sha(raw)!=pin: raise ValueError('identity')
        def unique(pairs):
            result={}
            for k,v in pairs:
                if k in result: raise ValueError('duplicate key')
                result[k]=v
            return result
        v=json.loads(raw,object_pairs_hook=unique)
        a=c.execute('SELECT source,tests FROM ccl_approval WHERE slot=?',(slot,)).fetchone()
        if not a or not isinstance(v,dict) or set(v)!={'slot','source','log','exit'} or v['slot']!=slot or v['source']!=a[0]: raise ValueError('binding')
        return reconcile(v['log'],v['exit'],json.loads(a[1]))
    def ingest(self,slot,raw,pin):
        with self.tx() as c:
            self.derive(c,slot,raw,pin)
            c.execute('INSERT INTO ccl_receipt VALUES(?,?,?) ON CONFLICT(slot,digest) DO NOTHING',(slot,pin,raw))
    def summary(self):
        with self.tx() as c:
            if c.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or c.execute('PRAGMA foreign_key_check').fetchall(): raise ValueError('database integrity')
            groups={}
            for s,h,r in c.execute('SELECT slot,digest,raw FROM ccl_receipt ORDER BY slot,digest'):
                groups.setdefault(s,[]).append(self.derive(c,s,r,h))
            conflicts=[s for s,v in groups.items() if len(v)>1]
            return {'conflicts':conflicts,'retained':groups,'pass':sum(v[0]['observed']['PASS'] for s,v in groups.items() if s not in conflicts and v[0]['verdict']=='PASS')}
