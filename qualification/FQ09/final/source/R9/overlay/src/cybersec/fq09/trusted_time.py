"""Synthetic signed time assertion. Never establishes trusted wall time."""
import hashlib
import struct
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .hardware import verify as verify_hardware

DOMAIN = b'FQ09-TIME/1\x00'

def message(context, submission, nonce, proof, timestamp):
    if type(timestamp) is not int or not 0 <= timestamp < 2**63:
        raise ValueError('timestamp')
    receipt = verify_hardware(context, submission, nonce, proof)
    return DOMAIN + bytes.fromhex(receipt['custody_challenge_sha256']) + bytes.fromhex(receipt['proof_sha256']) + struct.pack('>Q', timestamp)

def verify(context, submission, nonce, proof, *, timestamp, time_key, expected_time_key_sha256, time_signature, earliest, latest, mode='LOCAL_SYNTHETIC'):
    if type(mode) is not str or mode != 'LOCAL_SYNTHETIC':
        raise ValueError('independent trusted time unavailable')
    if any(type(x) is not int or not 0 <= x < 2**63 for x in (earliest, latest, timestamp)) or not earliest <= timestamp <= latest or timestamp != context.at:
        raise ValueError('synthetic time interval/context mismatch')
    if type(time_key) is not bytes or len(time_key) != 32 or type(expected_time_key_sha256) is not str or hashlib.sha256(time_key).hexdigest() != expected_time_key_sha256 or time_key == submission['public_key']:
        raise ValueError('synthetic time key pin')
    if type(time_signature) is not bytes or len(time_signature) != 64:
        raise ValueError('time signature')
    payload = message(context, submission, nonce, proof, timestamp)
    try:
        Ed25519PublicKey.from_public_bytes(time_key).verify(time_signature, payload)
    except InvalidSignature as exc:
        raise ValueError('invalid time signature') from exc
    return {'schema':'FQ09-TIME/1','result':'PASS','scope':'LOCAL_SYNTHETIC','timestamp':timestamp,'time_trust':'NOT_ESTABLISHED','hardware_root':'NOT_ESTABLISHED','protected_storage':'NOT_ESTABLISHED','independent_trust':'NOT_ESTABLISHED','production':'BLOCKED/NO-GO','assertion_sha256':hashlib.sha256(payload).hexdigest()}
