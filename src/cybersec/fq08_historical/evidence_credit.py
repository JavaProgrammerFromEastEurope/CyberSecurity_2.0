"""Read-only accounting over independently approved run slots; no execution authority."""
from collections import Counter, defaultdict
import json, hashlib

def summarize(records, approved):
    groups=defaultdict(set)
    for slot, result in records:
        if slot not in approved: raise ValueError('unapproved slot')
        c=result['observed']; missing=result['unobserved']; code=result['exit']; verdict=result['verdict']
        if set(c)!=set(('PASS','ERROR','FAIL','SKIP','TIMEOUT')) or any(type(v) is not int or v<0 for v in c.values()): raise ValueError('counts')
        if len(set(missing))!=len(missing) or sum(c[k] for k in ('PASS','ERROR','FAIL','SKIP'))+len(missing)!=approved[slot]: raise ValueError('coverage')
        expected='TIMEOUT' if code==124 else 'RUN_FAILED' if code==1 and c['ERROR']+c['FAIL'] else 'INCOMPLETE' if code==0 and c['SKIP'] else 'PASS' if code==0 else None
        if verdict!=expected or expected is None or c['TIMEOUT']!=int(code==124) or (code!=124 and missing) or (code==0 and c['ERROR']+c['FAIL']): raise ValueError('semantic mismatch')
        groups[slot].add(json.dumps(result,sort_keys=True,separators=(',',':')))
    totals=Counter(); conflicts=[]; retained={}
    for slot, variants in sorted(groups.items()):
        retained[slot]=[json.loads(v) for v in sorted(variants)]
        if len(variants)!=1: conflicts.append(slot); continue
        r=retained[slot][0]; totals.update(r['observed'])
    return {'totals':dict(totals),'conflicts':conflicts,'retained':retained,'missing_slots':sorted(set(approved)-set(groups))}

def content_identity(files):
    return hashlib.sha256(json.dumps({k:hashlib.sha256(v).hexdigest() for k,v in files.items()},sort_keys=True,separators=(',',':')).encode()).hexdigest()
