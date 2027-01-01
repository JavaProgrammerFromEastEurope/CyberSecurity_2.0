"""Read-only byte-level binding for synthetic evidence; no trust admission."""
import hashlib, re
from .envelope import validate
MAX=1048576

def digest(raw):
    if type(raw) is not bytes or len(raw)>MAX: raise ValueError('bytes/size')
    return hashlib.sha256(raw).hexdigest()

def verify(envelope, expected, source, artifact, manifest):
    obj=validate(envelope, expected)
    if type(manifest) is not bytes or len(manifest)>256: raise ValueError('manifest size/type')
    actual={'source':digest(source),'artifact':digest(artifact)}
    canonical=''.join(actual[k]+'  '+k+'\n' for k in sorted(actual)).encode('ascii')
    if manifest!=canonical: raise ValueError('manifest mismatch')
    for k in actual:
        if actual[k]!=obj[k+'_sha256']: raise ValueError('content mismatch')
    return {'schema':'FQ09-BINDING/1','scope':'LOCAL_SYNTHETIC','production':'BLOCKED/NO-GO','independent_trust':'NOT_ESTABLISHED','digests':actual}
