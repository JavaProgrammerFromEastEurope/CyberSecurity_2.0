"""Read-only synthetic replay check against an explicitly pinned registry snapshot."""
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .rollback import verify as verify_checkpoint
DOMAIN=b'FQ09-REPLAY/1\x00'
def digest(b): return hashlib.sha256(b).hexdigest()
def registry_bytes(consumed):
    if type(consumed) is not tuple or len(consumed)>4096 or any(type(x) is not bytes or len(x)!=32 for x in consumed): raise ValueError('registry format')
    if tuple(sorted(set(consumed)))!=consumed: raise ValueError('registry canonical order')
    return DOMAIN+b'REGISTRY\x00'+b''.join(consumed)
def message(identifier, checkpoint, registry_pin):
    if type(identifier) is not bytes or len(identifier)!=32: raise ValueError('identifier')
    for x in (checkpoint,registry_pin):
        if type(x) is not str or len(x)!=64 or any(c not in '0123456789abcdef' for c in x): raise ValueError('digest format')
    return DOMAIN+b'REQUEST\x00'+identifier+bytes.fromhex(checkpoint)+bytes.fromhex(registry_pin)
def verify(*, rollback_args, identifier, consumed, registry_pin, replay_key, key_pin, signature, mode='LOCAL_SYNTHETIC'):
    if type(mode) is not str or mode!='LOCAL_SYNTHETIC': raise ValueError('protected consumption registry unavailable')
    if digest(registry_bytes(consumed))!=registry_pin: raise ValueError('registry pin')
    r=verify_checkpoint(**rollback_args)
    s=rollback_args['state_args']; t=s['time_args']
    if type(replay_key) is not bytes or len(replay_key)!=32 or digest(replay_key)!=key_pin: raise ValueError('replay key pin')
    if replay_key in (rollback_args['anchor_key'],s['state_key'],t['time_key'],t['submission']['public_key']): raise ValueError('replay key separation')
    payload=message(identifier,r['checkpoint_sha256'],registry_pin)
    if type(signature) is not bytes or len(signature)!=64: raise ValueError('signature format')
    try: Ed25519PublicKey.from_public_bytes(replay_key).verify(signature,payload)
    except InvalidSignature as exc: raise ValueError('invalid replay signature') from exc
    if identifier in consumed: raise ValueError('identifier already consumed')
    return {**r,'schema':'FQ09-REPLAY/1','identifier':identifier.hex(),'registry_sha256':registry_pin,'consumption':'NOT_PERFORMED','replay_resistance':'NOT_ESTABLISHED','registry_trust':'NOT_ESTABLISHED'}
