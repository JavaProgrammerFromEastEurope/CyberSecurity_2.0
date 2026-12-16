"""Closed JSON Schema for product result; no unknown fields, including nested objects."""
import re

def const(v): return {'const':v}
def obj(fields): return {'type':'object','properties':fields,'required':list(fields),'additionalProperties':False}
HEX={'type':'string','pattern':'^[0-9a-f]{64}$','minLength':64,'maxLength':64}
N={'type':'integer','minimum':0}
POS={'type':'integer','minimum':1}
BASE={'schema':const('FQ09-PRODUCT/1'),'result':const('PASS'),'scope':const('LOCAL_SYNTHETIC'),'production':const('BLOCKED/NO-GO'),'independent_trust':const('NOT_ESTABLISHED')}
VER=obj({'schema':const('FQ09-REPLAY/1'),'result':const('PASS'),'scope':const('LOCAL_SYNTHETIC'),'counter':N,**{k:HEX for k in ('state_sha256','checkpoint_sha256','identifier','registry_sha256')},**{k:const('NOT_ESTABLISHED') for k in ('monotonic_trust','rollback_resistance','time_trust','hardware_root','protected_storage','independent_trust','anchor_trust','replay_resistance','registry_trust')},'production':const('BLOCKED/NO-GO'),'consumption':const('NOT_PERFORMED')})
CHAIN=obj({'schema':const('FQ09-CHAIN/1'),'count':POS,'head':HEX,'anchor':const('NOT_ESTABLISHED'),'production':const('BLOCKED/NO-GO')})
BIND=obj({**{k:HEX for k in ('identifier','request_sha256','receipt_sha256','link_sha256')},'sequence':POS})
PASS=obj({**BASE,'verification':VER,'chain':CHAIN,'bundle_sha256':HEX,'receipt_binding':BIND})
DENIED=obj({**BASE,'result':const('DENIED')})
SCHEMA={'$schema':'https://json-schema.org/draft/2020-12/schema','oneOf':[PASS,DENIED]}

def http_schema(branch): return obj({**branch['properties'],'request_id':{'type':'string','minLength':1}})

def _check(schema,v):
    if 'const' in schema:
        if type(v) is not type(schema['const']) or v!=schema['const']: raise ValueError('constant')
    elif schema['type']=='object':
        if type(v) is not dict or set(v)!=set(schema['required']): raise ValueError('fields')
        for k,s in schema['properties'].items(): _check(s,v[k])
    elif schema['type']=='integer':
        if type(v) is not int or v<schema['minimum']: raise ValueError('integer')
    elif schema['type']=='string':
        if type(v) is not str or len(v)<schema.get('minLength',0) or len(v)>schema.get('maxLength',len(v)) or ('pattern' in schema and not re.fullmatch(schema['pattern'],v)): raise ValueError('string')
    else: raise ValueError('schema')

def validate(value):
    _check(PASS if value.get('result')=='PASS' else DENIED,value)
    if value['result']=='PASS':
        if value['receipt_binding']['identifier']!=value['verification']['identifier'] or value['receipt_binding']['sequence']>value['chain']['count']: raise ValueError('cross-field binding')
    return value

# Explicit schemas; R2 remains available without silently changing its wire shape.
LEGACY_PASS=obj({k:v for k,v in PASS['properties'].items() if k!='receipt_binding'})
V2_PASS=obj({**PASS['properties'],'schema':const('FQ09-PRODUCT/2')})
V2_DENIED=obj({**DENIED['properties'],'schema':const('FQ09-PRODUCT/2')})
VERSIONS={'legacy':(LEGACY_PASS,DENIED),'r2':(PASS,DENIED),'2':(V2_PASS,V2_DENIED)}
def project(value, version):
    validate(value)  # never project an unbound success
    out=dict(value)
    if version=='legacy': out.pop('receipt_binding',None)
    if version=='2': out['schema']='FQ09-PRODUCT/2'
    pair=VERSIONS[version]
    _check(pair[0 if out['result']=='PASS' else 1],out)
    return out
