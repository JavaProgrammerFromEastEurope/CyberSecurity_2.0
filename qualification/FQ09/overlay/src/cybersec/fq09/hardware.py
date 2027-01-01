"""Offline hardware-root admission boundary. No hardware backend is commissioned."""
from .custody import verify as verify_custody
import hashlib

class HardwareUnavailable(ValueError):
    pass

def verify(context, submission, nonce, proof, *, mode='LOCAL_SYNTHETIC', hardware_evidence=None):
    if type(mode) is not str or mode != 'LOCAL_SYNTHETIC':
        raise HardwareUnavailable('no independently commissioned hardware verifier')
    if hardware_evidence is not None:
        raise HardwareUnavailable('hardware evidence cannot be authenticated by this backend')
    receipt = verify_custody(context, submission, nonce, proof)
    return {'schema':'FQ09-HARDWARE/1','result':'PASS','scope':'LOCAL_SYNTHETIC',
            'hardware_root':'NOT_ESTABLISHED','hardware_admission':'DENIED',
            'protected_storage':receipt['protected_storage'],
            'independent_trust':'NOT_ESTABLISHED','production':'BLOCKED/NO-GO',
            'custody_challenge_sha256':receipt['challenge_sha256'],
            'proof_sha256':hashlib.sha256(proof).hexdigest()}
