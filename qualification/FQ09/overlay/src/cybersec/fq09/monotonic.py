"""Read-only synthetic successor verification; no persistent or hardware state."""
import hashlib
import struct
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .trusted_time import verify as verify_time

DOMAIN = b'FQ09-MONOTONIC/1\x00'

def message(previous, counter, previous_digest, time_args):
    if any(type(x) is not int or not 0 <= x < 2**63 for x in (previous, counter)) or counter != previous + 1:
        raise ValueError('not an immediate successor')
    if type(previous_digest) is not bytes or len(previous_digest) != 32:
        raise ValueError('previous digest')
    receipt = verify_time(**time_args)
    return DOMAIN + struct.pack('>QQ', previous, counter) + previous_digest + bytes.fromhex(receipt['assertion_sha256'])

def verify(*, previous, counter, previous_digest, expected_previous_digest, state_key, expected_key_sha256, signature, time_args, mode='LOCAL_SYNTHETIC'):
    if type(mode) is not str or mode != 'LOCAL_SYNTHETIC':
        raise ValueError('protected monotonic provider unavailable')
    if type(expected_previous_digest) is not bytes or previous_digest != expected_previous_digest:
        raise ValueError('previous state pin')
    if type(state_key) is not bytes or len(state_key) != 32 or hashlib.sha256(state_key).hexdigest() != expected_key_sha256:
        raise ValueError('state key pin')
    if state_key in (time_args['time_key'], time_args['submission']['public_key']):
        raise ValueError('key separation')
    if type(signature) is not bytes or len(signature) != 64:
        raise ValueError('signature')
    payload = message(previous, counter, previous_digest, time_args)
    try:
        Ed25519PublicKey.from_public_bytes(state_key).verify(signature, payload)
    except InvalidSignature as exc:
        raise ValueError('invalid state signature') from exc
    return dict(schema='FQ09-MONOTONIC/1', result='PASS', scope='LOCAL_SYNTHETIC', counter=counter, state_sha256=hashlib.sha256(payload).hexdigest(), monotonic_trust='NOT_ESTABLISHED', rollback_resistance='NOT_ESTABLISHED', time_trust='NOT_ESTABLISHED', hardware_root='NOT_ESTABLISHED', protected_storage='NOT_ESTABLISHED', independent_trust='NOT_ESTABLISHED', production='BLOCKED/NO-GO')
