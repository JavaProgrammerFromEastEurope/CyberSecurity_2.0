"""Synthetic checkpoint comparison; no protected anchor or production admission."""
import hashlib
import struct
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .monotonic import verify as verify_state
DOMAIN=b'FQ09-ROLLBACK/1\x00'

def message(counter, digest):
    if type(counter) is not int or not 0 <= counter < 2**63 or type(digest) is not bytes or len(digest)!=32:
        raise ValueError('checkpoint format')
    return DOMAIN+struct.pack('>Q',counter)+digest

def verify(*, state_args, anchor_counter, anchor_digest, anchor_key, anchor_pin, checkpoint_pin, signature, mode='LOCAL_SYNTHETIC'):
    if type(mode) is not str or mode!='LOCAL_SYNTHETIC':
        raise ValueError('protected anchor unavailable')
    payload=message(anchor_counter,anchor_digest)
    if type(checkpoint_pin) is not str or hashlib.sha256(payload).hexdigest()!=checkpoint_pin:
        raise ValueError('checkpoint pin')
    if type(anchor_key) is not bytes or len(anchor_key)!=32 or type(anchor_pin) is not str or hashlib.sha256(anchor_key).hexdigest()!=anchor_pin:
        raise ValueError('anchor key pin')
    if anchor_key in (state_args['state_key'],state_args['time_args']['time_key'],state_args['time_args']['submission']['public_key']):
        raise ValueError('anchor key separation')
    if type(signature) is not bytes or len(signature)!=64:
        raise ValueError('anchor signature')
    try:
        Ed25519PublicKey.from_public_bytes(anchor_key).verify(signature,payload)
    except InvalidSignature as exc:
        raise ValueError('invalid anchor signature') from exc
    receipt=verify_state(**state_args)
    if receipt['counter']!=anchor_counter or bytes.fromhex(receipt['state_sha256'])!=anchor_digest:
        raise ValueError('state differs from pinned checkpoint')
    return {**receipt,'schema':'FQ09-ROLLBACK/1','checkpoint_sha256':checkpoint_pin,'anchor_trust':'NOT_ESTABLISHED','rollback_resistance':'NOT_ESTABLISHED'}
