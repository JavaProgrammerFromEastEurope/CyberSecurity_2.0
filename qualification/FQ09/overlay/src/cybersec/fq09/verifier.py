"""Verifier-owned synthetic policy; no producer receipt is trusted."""
from dataclasses import dataclass
import re, hashlib, json
from .domain import verify as verify_domain

@dataclass(frozen=True)
class Context:
    domain: str
    signer: str
    at: int
    domain_pin: str
    authorization_pin: str
    registry_pin: str
    lifecycle_pin: str
    envelope_pin: str
    def __post_init__(self):
        for v in (self.domain,self.signer):
            if type(v) is not str or not re.fullmatch(r'[a-z][a-z0-9_-]{0,63}',v): raise ValueError('context identity')
        if type(self.at) is not int or not 0<=self.at<2**63: raise ValueError('context time')
        for v in (self.domain_pin,self.authorization_pin,self.registry_pin,self.lifecycle_pin,self.envelope_pin):
            if type(v) is not str or not re.fullmatch('[0-9a-f]{64}',v): raise ValueError('context pin')

FIELDS={'policy','domain_signature','authorization','registry','lifecycle','envelope','source','artifact','manifest','public_key','signature'}
def review(context, submission):
    if type(context) is not Context or type(submission) is not dict or set(submission)!=FIELDS: raise ValueError('contract fields')
    if any(type(v) is not bytes for v in submission.values()): raise ValueError('submission type')
    receipt=verify_domain(**submission, pin=context.domain_pin, domain=context.domain, authorization_pin=context.authorization_pin, registry_pin=context.registry_pin, lifecycle_pin=context.lifecycle_pin, at=context.at, signer=context.signer, expected=context.envelope_pin)
    if receipt.get('production')!='BLOCKED/NO-GO' or receipt.get('independent_trust')!='NOT_ESTABLISHED': raise ValueError('unsafe receipt')
    return {'schema':'FQ09-VERIFIER/1','result':'PASS','scope':'LOCAL_SYNTHETIC','production':'BLOCKED/NO-GO','independent_trust':'NOT_ESTABLISHED','context_sha256':hashlib.sha256(json.dumps(vars(context),sort_keys=True,separators=(',',':')).encode()).hexdigest(),'verified':receipt}
