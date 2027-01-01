"""Synthetic domain binding, not independent trust or OS isolation."""
import hashlib,json,re
from .envelope import unique
from .authorization import verify as authorize
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

def verify(policy,pin,*,domain,domain_signature,authorization,authorization_pin,registry,registry_pin,lifecycle,lifecycle_pin,at,signer,**args):
    if type(policy) is not bytes or len(policy)>65536 or type(pin) is not str or hashlib.sha256(policy).hexdigest()!=pin: raise ValueError('domain pin')
    try: obj=json.loads(policy.decode('ascii'),object_pairs_hook=unique)
    except (UnicodeError,RecursionError) as e: raise ValueError('encoding') from e
    expected={'schema':'FQ09-DOMAIN/1','domain':domain,'authorization_sha256':authorization_pin,'registry_sha256':registry_pin,'lifecycle_sha256':lifecycle_pin}
    if type(domain) is not str or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}',domain) or obj!=expected or json.dumps(expected,sort_keys=True,separators=(',',':')).encode()!=policy: raise ValueError('domain policy')
    receipt=authorize(authorization,authorization_pin,registry,registry_pin,lifecycle,lifecycle_pin,at=at,signer=signer,**args)
    if type(domain_signature) is not bytes or len(domain_signature)!=64: raise ValueError('domain signature')
    try: Ed25519PublicKey.from_public_bytes(args['public_key']).verify(domain_signature,b'FQ09-DOMAIN/1\x00'+bytes.fromhex(pin)+bytes.fromhex(args['expected']))
    except InvalidSignature as e: raise ValueError('domain signature') from e
    return {**receipt,'schema':'FQ09-DOMAIN/1','domain':domain,'domain_sha256':pin,'domain_trust':'SYNTHETIC_ONLY'}
