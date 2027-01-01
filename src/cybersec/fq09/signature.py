"""Offline synthetic signature verification; no authorization or trust admission."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .binding import verify as verify_binding
DOMAIN = b'FQ09-SIGNATURE/1\x00'

def verify(envelope, expected, source, artifact, manifest, public_key, signature):
    if type(public_key) is not bytes or len(public_key) != 32:
        raise ValueError('public key format')
    if type(signature) is not bytes or len(signature) != 64:
        raise ValueError('signature format')
    receipt = verify_binding(envelope, expected, source, artifact, manifest)
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, DOMAIN + envelope)
    except InvalidSignature as exc:
        raise ValueError('invalid signature') from exc
    return {**receipt, 'schema':'FQ09-SIGNATURE/1', 'signature':'VALID', 'key_trust':'NOT_ESTABLISHED'}
