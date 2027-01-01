"""Offline synthetic evidence envelope, not an authorization or signature."""
import json, hashlib, re
MAX=65536

def canonical(obj):
    if type(obj) is not dict or set(obj)!= {'schema','scope','production','source_sha256','artifact_sha256'}: raise ValueError('fields')
    if obj['schema']!='FQ09-ENVELOPE/1' or obj['scope']!='LOCAL_SYNTHETIC' or obj['production']!='BLOCKED/NO-GO': raise ValueError('policy')
    for k in ('source_sha256','artifact_sha256'):
        if type(obj[k]) is not str or not re.fullmatch('[0-9a-f]{64}',obj[k]): raise ValueError('digest')
    return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')

def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise ValueError('duplicate')
        out[k]=v
    return out

def validate(raw, expected_sha256):
    if type(raw) is not bytes or len(raw)>MAX: raise ValueError('size/type')
    if type(expected_sha256) is not str or hashlib.sha256(raw).hexdigest()!=expected_sha256: raise ValueError('binding')
    try: obj=json.loads(raw.decode('ascii'),object_pairs_hook=unique)
    except (UnicodeError,RecursionError) as e: raise ValueError('encoding/depth') from e
    if canonical(obj)!=raw: raise ValueError('noncanonical')
    return obj
