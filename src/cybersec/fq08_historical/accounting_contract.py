"""Read-only synthetic accounting; legacy claims never become verified credit."""
import json, sqlite3, re
from pathlib import Path
from contextlib import closing
from .evidence_credit import summarize
from .canonical_credit import audit

def review(path, *, profile):
    if profile == 'canonical':
        result = audit(path)
        return {'schema':'FQ08-ACC/1','profile':profile,'verified_local_pass':result['pass'],'historical_claims':None,'detail':result}
    if profile != 'persistent':
        raise ValueError('explicit supported profile required')
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)) as c:
        c.execute('PRAGMA query_only=ON'); c.execute('BEGIN')
        if c.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or c.execute('PRAGMA foreign_key_check').fetchall(): raise ValueError('integrity')
        approvals={s:(d,n) for s,d,n in c.execute('SELECT slot,digest,count FROM approvals')}
        if any(not s or not re.fullmatch('[0-9a-f]{64}',d) or type(n) is not int or n<1 for s,(d,n) in approvals.items()): raise ValueError('approval')
        rows=c.execute('SELECT slot,digest,result FROM receipts ORDER BY slot,digest,result').fetchall()
        records=[]
        for s,d,r in rows:
            if s not in approvals or d!=approvals[s][0]: raise ValueError('binding')
            records.append((s,json.loads(r)))
        result=summarize(records,{s:n for s,(d,n) in approvals.items()})
        return {'schema':'FQ08-ACC/1','profile':profile,'verified_local_pass':0,'historical_claims':result,'detail':{'approvals':approvals,'original_receipts':rows}}
