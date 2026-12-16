"""Read-only accounting view of trusted local CCL synthetic receipts."""
import json, sqlite3
from pathlib import Path
from contextlib import closing
from .concurrent_credit import Ledger, sha

def canonical(raw):
    # Called only after legacy derive validates duplicate keys and schema.
    return sha(json.dumps(json.loads(raw),sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode())

def audit(path):
    # No constructor, schema creation or write transaction.
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)) as c:
        c.execute('PRAGMA query_only=ON'); c.execute('BEGIN')
        if c.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or c.execute('PRAGMA foreign_key_check').fetchall(): raise ValueError('integrity')
        slots={s:{} for s, in c.execute('SELECT slot FROM ccl_approval')}
        legacy=object.__new__(Ledger)
        for s,h,r in c.execute('SELECT slot,digest,raw FROM ccl_receipt ORDER BY slot,digest'):
            result=legacy.derive(c,s,r,h)
            group=slots[s].setdefault(canonical(r),{'result':result,'raw_digests':[]})
            group['raw_digests'].append(h)
        conflicts=sorted(s for s,g in slots.items() if len(g)>1)
        missing=sorted(s for s,g in slots.items() if not g)
        credit=sum(next(iter(g.values()))['result']['observed']['PASS'] for g in slots.values() if len(g)==1 and next(iter(g.values()))['result']['verdict']=='PASS')
        old=sum(next(iter(g.values()))['result']['observed']['PASS'] for g in slots.values() if len(g)==1 and len(next(iter(g.values()))['raw_digests'])==1 and next(iter(g.values()))['result']['verdict']=='PASS')
        return {'slots':slots,'conflicts':conflicts,'missing':missing,'pass':credit,'legacy_pass':old,'raw_count':sum(len(v['raw_digests']) for g in slots.values() for v in g.values())}
