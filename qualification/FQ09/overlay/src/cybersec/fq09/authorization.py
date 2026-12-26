"""Offline synthetic signer authorization; caller pins are not independent trust."""
import hashlib,json,re
from .envelope import unique
from .registry import identity,load
from .lifecycle import verify as verify_lifecycle

def verify(policy,pin,registry,registry_pin,lifecycle,lifecycle_pin,*,at,signer,**args):
    if type(policy) is not bytes or len(policy)>65536 or hashlib.sha256(policy).hexdigest()!=pin: raise ValueError('authorization pin')
    obj=json.loads(policy.decode('ascii'),object_pairs_hook=unique)
    if type(obj) is not dict or set(obj)!={'schema','registry_sha256','lifecycle_sha256','signers'} or obj['schema']!='FQ09-AUTHORIZATION/1' or obj['registry_sha256']!=registry_pin or obj['lifecycle_sha256']!=lifecycle_pin or type(obj['signers']) is not list: raise ValueError('schema')
    keys=load(registry,registry_pin); rows={}; names=set()
    for r in obj['signers']:
        if type(r) is not dict or set(r)!={'id','signer','scope'} or type(r['id']) is not str or r['id'] not in keys or r['id'] in rows or type(r['signer']) is not str or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}',r['signer']) or r['signer'] in names or r['scope']!='LOCAL_SYNTHETIC': raise ValueError('signer entry')
        rows[r['id']]=r; names.add(r['signer'])
    if set(rows)!=set(keys) or list(rows)!=sorted(rows) or json.dumps(obj,sort_keys=True,separators=(',',':')).encode('ascii')!=policy: raise ValueError('coverage/canonical')
    row=rows.get(identity(args['public_key']))
    if row is None or type(signer) is not str or signer!=row['signer']: raise ValueError('signer denied')
    receipt=verify_lifecycle(lifecycle,lifecycle_pin,registry,registry_pin,at=at,**args)
    return {**receipt,'schema':'FQ09-AUTHORIZATION/1','authorization_sha256':pin,'signer':signer,'authorization':'SYNTHETIC_ALLOWLIST','identity_trust':'NOT_ESTABLISHED'}
