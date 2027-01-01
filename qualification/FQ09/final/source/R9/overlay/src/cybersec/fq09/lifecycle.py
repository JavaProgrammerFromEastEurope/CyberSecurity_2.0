"""Synthetic offline lifecycle policy; time and policy pin are caller supplied."""
import hashlib,json
from .envelope import unique
from .registry import load,verify as verify_registry,identity

def verify(policy, policy_pin, registry, registry_pin, *, at, **args):
    if type(at) is not int or not 0<=at<=2**63-1: raise ValueError('test time')
    if type(policy) is not bytes or len(policy)>65536 or hashlib.sha256(policy).hexdigest()!=policy_pin: raise ValueError('policy pin')
    obj=json.loads(policy.decode('ascii'),object_pairs_hook=unique)
    if type(obj) is not dict or set(obj)!={'schema','registry_sha256','keys'} or obj['schema']!='FQ09-LIFECYCLE/1' or obj['registry_sha256']!=registry_pin or type(obj['keys']) is not list: raise ValueError('policy schema')
    keys=load(registry,registry_pin); rows={}
    for r in obj['keys']:
        if type(r) is not dict or set(r)!={'id','start','end','status'} or type(r['id']) is not str or r['id'] not in keys or r['id'] in rows: raise ValueError('entry')
        if type(r['start']) is not int or type(r['end']) is not int or not 0<=r['start']<r['end']<=2**63-1 or r['status'] not in ('ACTIVE','REVOKED'): raise ValueError('lifecycle')
        rows[r['id']]=r
    if set(rows)!=set(keys) or list(rows)!=sorted(rows) or json.dumps(obj,sort_keys=True,separators=(',',':')).encode('ascii')!=policy: raise ValueError('coverage/canonical')
    kid=identity(args['public_key']); r=rows.get(kid)
    if r is None or r['status']!='ACTIVE' or not r['start']<=at<r['end']: raise ValueError('key not active')
    receipt=verify_registry(registry,registry_pin,**args)
    return {**receipt,'schema':'FQ09-LIFECYCLE/1','policy_sha256':policy_pin,'test_time':at,'time_trust':'NOT_ESTABLISHED','lifecycle':'ACTIVE'}
