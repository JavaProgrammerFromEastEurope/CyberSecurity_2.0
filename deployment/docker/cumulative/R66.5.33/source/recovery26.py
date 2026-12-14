"""Read-only qualification helpers; no Docker execution or production admission."""
import gzip, hashlib, io, json, pathlib
from integrity import parse, LAYERS
from verify import EXPECTED

def config(raw):
    obj=parse(raw)
    if json.dumps(obj,sort_keys=True)!=json.dumps(EXPECTED,sort_keys=True):
        raise ValueError('configuration drift or type mismatch')

def diff_id(raw, media, expected, limit=64*1024*1024):
    if media not in LAYERS: raise ValueError('media')
    stream=gzip.GzipFile(fileobj=io.BytesIO(raw)) if media.endswith('+gzip') else io.BytesIO(raw)
    h=hashlib.sha256(); total=0
    with stream:
        while chunk:=stream.read(65536):
            total+=len(chunk)
            if total>limit: raise ValueError('expanded size limit')
            h.update(chunk)
    if expected!='sha256:'+h.hexdigest(): raise ValueError('diff_id mismatch')
    return True

def cyclonedx_fixture():
    return {'bomFormat':'CycloneDX','specVersion':'1.5','version':1,'components':[{'type':'file','name':'doctor.py','hashes':[{'alg':'SHA-256','content':hashlib.sha256(pathlib.Path(__file__).with_name('doctor.py').read_bytes()).hexdigest()}]}]}
