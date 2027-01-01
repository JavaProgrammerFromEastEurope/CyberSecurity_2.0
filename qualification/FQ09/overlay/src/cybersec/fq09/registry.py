"""Read-only synthetic key allowlist, not independent trust or authorization."""
import hashlib,json,re
from .envelope import unique
from .signature import verify as verify_signature
MAX=65536

def identity(key):
    if type(key) is not bytes or len(key)!=32: raise ValueError('key format')
    return hashlib.sha256(key).hexdigest()

def load(raw, expected):
    if type(raw) is not bytes or len(raw)>MAX or type(expected) is not str or hashlib.sha256(raw).hexdigest()!=expected: raise ValueError('registry binding')
    try: obj=json.loads(raw.decode('ascii'),object_pairs_hook=unique)
    except (UnicodeError,RecursionError) as e: raise ValueError('encoding') from e
    if type(obj) is not dict or set(obj)!={'schema','keys'} or obj['schema']!='FQ09-REGISTRY/1' or type(obj['keys']) is not list or not 1<=len(obj['keys'])<=128: raise ValueError('schema')
    keys={}
    for row in obj['keys']:
        if type(row) is not dict or set(row)!={'id','public_key'} or type(row['public_key']) is not str or not re.fullmatch('[0-9a-f]{64}',row['public_key']): raise ValueError('entry')
        key=bytes.fromhex(row['public_key']); kid=identity(key)
        if row['id']!=kid or kid in keys: raise ValueError('identity')
        keys[kid]=key
    if list(keys)!=sorted(keys) or json.dumps(obj,sort_keys=True,separators=(',',':')).encode('ascii')!=raw: raise ValueError('canonical')
    return keys

def verify(raw, expected_registry, *, envelope, expected, source, artifact, manifest, public_key, signature):
    keys=load(raw,expected_registry); kid=identity(public_key)
    if keys.get(kid)!=public_key: raise ValueError('unknown key')
    receipt=verify_signature(envelope,expected,source,artifact,manifest,public_key,signature)
    return {**receipt,'schema':'FQ09-REGISTRY/1','key_trust':'SYNTHETIC_ALLOWLIST','key_id':kid,'registry_sha256':expected_registry}
