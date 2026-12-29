from hash28 import stream_sha256
import hashlib, pathlib, re, zipfile
from integrity import parse
from recovery26 import config
PIN='6a88ee6def5d00aaa5bb7b406e077a2e25dcd01abb59a54bd7adf3818cf9bce5'
def historical(path):
    with open(path,'rb') as f:
        if stream_sha256(f)[0]!=PIN: raise ValueError('historical pin')
    with zipfile.ZipFile(path) as z:
        if z.testzip() is not None: raise ValueError('CRC')
        name='R66_5_14_DOCKER_STABILITY/SHA256SUMS.txt'
        rows=z.read(name).decode().splitlines(); seen=set()
        for row in rows:
            digest, rel=row.split(maxsplit=1); rel=rel[2:] if rel.startswith('./') else rel
            if rel in seen or hashlib.sha256(z.read(name.rsplit('/',1)[0]+'/'+rel)).hexdigest()!=digest: raise ValueError('manifest')
            seen.add(rel)
        if len(seen)!=79: raise ValueError('manifest count')
    return 79
def source_sbom(raw, root):
    s=parse(raw)
    if set(s)!={'bomFormat','specVersion','version','components'} or s['bomFormat']!='CycloneDX' or s['specVersion']!='1.5' or type(s['version']) is not int or s['version']!=1: raise ValueError('profile')
    if not isinstance(s['components'],list) or len(s['components'])!=1: raise ValueError('inventory')
    c=s['components'][0]
    expected={'type':'file','name':'doctor.py','hashes':[{'alg':'SHA-256','content':hashlib.sha256((root/'doctor.py').read_bytes()).hexdigest()}]}
    if c!=expected: raise ValueError('source binding')
    return True
if __name__=='__main__':
    import sys
    root=pathlib.Path(__file__).parent
    config((root/'compose.json').read_bytes()); source_sbom((root/'source.cdx.json').read_bytes(),root)
    print('STATIC CONFIG PASS; SOURCE SBOM PROFILE PASS; HISTORICAL MANIFEST',historical(sys.argv[1]))
