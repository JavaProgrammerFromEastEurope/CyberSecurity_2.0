"""Offline custody challenge verification; never grants production admission."""
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .verifier import review

DOMAIN=b'FQ09-CUSTODY/1\x00'
def challenge(context, submission, nonce):
    if type(nonce) is not bytes or len(nonce)!=32: raise ValueError('nonce')
    receipt=review(context,submission)
    return DOMAIN+bytes.fromhex(receipt['context_sha256'])+hashlib.sha256(submission['envelope']).digest()+submission['public_key']+nonce

def verify(context, submission, nonce, proof, *, mode='LOCAL_SYNTHETIC'):
    if type(mode) is not str or mode!='LOCAL_SYNTHETIC': raise ValueError('protected provider unavailable')
    if type(proof) is not bytes or len(proof)!=64: raise ValueError('provider proof unavailable')
    message=challenge(context,submission,nonce)
    try: Ed25519PublicKey.from_public_bytes(submission['public_key']).verify(proof,message)
    except InvalidSignature as exc: raise ValueError('custody proof invalid') from exc
    return {'schema':'FQ09-CUSTODY/1','result':'PASS','scope':'LOCAL_SYNTHETIC','custody':'POSSESSION_ONLY','protected_storage':'NOT_ESTABLISHED','independent_trust':'NOT_ESTABLISHED','production':'BLOCKED/NO-GO','challenge_sha256':hashlib.sha256(message).hexdigest()}
