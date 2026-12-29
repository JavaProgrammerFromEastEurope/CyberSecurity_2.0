"""Offline review of a manually built diagnostic image's inspect JSON."""
import json,re,sys

def qualify(data):
    if not isinstance(data,list) or len(data)!=1: raise ValueError('one image required')
    d=data[0]; c=d['Config']
    if not re.fullmatch(r'sha256:[0-9a-f]{64}',d['Id']): raise ValueError('image ID')
    if (d['Os'],d['Architecture'],c['User'],c['Entrypoint']) != ('linux','arm64','10001:10001',['python','-B','/opt/doctor.py']): raise ValueError('image configuration')
    if c.get('Cmd') not in (None,[]): raise ValueError('unexpected command')
    return {'image_id':d['Id'],'image_metadata':'PASS','build':'UNVERIFIED','runtime':'NOT_RUN','production':'BLOCKED/NO-GO'}
if __name__=='__main__':
    try:
        with open(sys.argv[1]) as f: print(json.dumps(qualify(json.load(f))))
    except (OSError,ValueError,KeyError,TypeError,IndexError) as e:
        print(json.dumps({'image_metadata':'FAIL','error':str(e),'production':'BLOCKED/NO-GO'})); sys.exit(1)
