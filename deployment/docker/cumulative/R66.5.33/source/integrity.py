"""Offline, read-only qualification of a restricted OCI image layout."""
import hashlib,json,pathlib,re
INDEX='application/vnd.oci.image.index.v1+json'
MANIFEST='application/vnd.oci.image.manifest.v1+json'
CONFIG='application/vnd.oci.image.config.v1+json'
LAYERS={'application/vnd.oci.image.layer.v1.tar','application/vnd.oci.image.layer.v1.tar+gzip'}
def parse(raw):
    def pairs(items):
        out={}
        for k,v in items:
            if k in out: raise ValueError('duplicate key')
            out[k]=v
        return out
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
def read(root,relative,limit=8*1024*1024):
    from stream30 import opened
    with opened(root,relative) as f:
        raw=f.read(limit+1)
        if len(raw)>limit: raise ValueError('oversized file')
        return raw

def qualify(root,sbom_raw):
    root=pathlib.Path(root).resolve(strict=True)
    if parse(read(root,'oci-layout'))!={'imageLayoutVersion':'1.0.0'}: raise ValueError('layout')
    index=parse(read(root,'index.json')); seen=set(); subjects=set(); active=set()
    def blob(d,allowed):
        digest=d['digest']; size=d['size']
        if d['mediaType'] not in allowed or not re.fullmatch('sha256:[0-9a-f]{64}',digest) or type(size) is not int or size<0: raise ValueError('descriptor')
        raw=read(root,'blobs/sha256/'+digest[7:])
        if len(raw)!=size or hashlib.sha256(raw).hexdigest()!=digest[7:]: raise ValueError('blob integrity')
        seen.add(digest); return raw
    def walk(obj,depth=0):
        if depth>8 or obj['schemaVersion']!=2 or obj.get('mediaType')!=INDEX or not obj['manifests']: raise ValueError('index')
        for d in obj['manifests']:
            raw=blob(d,{INDEX,MANIFEST}); digest=d['digest']
            if digest in active: raise ValueError('cycle')
            active.add(digest); m=parse(raw)
            if d['mediaType']==INDEX: walk(m,depth+1)
            else:
                if m['schemaVersion']!=2 or m.get('mediaType')!=MANIFEST: raise ValueError('manifest')
                c=parse(blob(m['config'],{CONFIG}))
                if not c.get('architecture') or not c.get('os') or c['rootfs']['type']!='layers' or len(c['rootfs']['diff_ids'])!=len(m['layers']): raise ValueError('config')
                from stream30 import layer as verify_layer
                for layer, expected in zip(m['layers'], c['rootfs']['diff_ids']):
                    verify_layer(root,layer,expected); seen.add(layer['digest'])
                subjects.add(digest)
            active.remove(digest)
    walk(index)
    s=parse(sbom_raw)
    if set(s)!={'schema','subjects','components'} or s['schema']!='local-sbom-binding-v1' or not isinstance(s['subjects'],list) or sorted(s['subjects'])!=sorted(subjects) or not isinstance(s['components'],list) or not s['components']: raise ValueError('SBOM binding')
    ids=set()
    for c in s['components']:
        if set(c)!={'id','name','version'} or any(not isinstance(v,str) or not v.strip() for v in c.values()) or c['id'] in ids: raise ValueError('component')
        ids.add(c['id'])
    return {'descriptor_integrity':'PASS','sbom_binding':'PASS','sbom_inventory_completeness':'NOT_ESTABLISHED','blobs':len(seen),'production':'BLOCKED/NO-GO'}
