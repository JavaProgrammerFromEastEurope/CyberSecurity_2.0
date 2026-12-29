"""Local diagnostic-only build, no container execution or production admission."""
import hashlib,json,os,platform,subprocess,sys,zipfile,stat
from pathlib import Path
from buildreceipt33 import review
from tarcheck33 import EXPECTED
BASE='docker.io/library/python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3'
DOCKER=['docker','--host','unix:///var/run/docker.sock']
def guard():
    if platform.system()!='Linux' or platform.machine()!='aarch64': raise ValueError('Linux ARM64 required')
    if any(k in os.environ for k in ('DOCKER_HOST','DOCKER_CONTEXT','BUILDX_BUILDER','BUILDKIT_HOST')): raise ValueError('Docker override denied')
    if not stat.S_ISSOCK(os.stat('/var/run/docker.sock').st_mode): raise ValueError('local socket required')
def run(snapshot,out):
    out=Path(out); raw=Path(snapshot).read_bytes(); result={'production':'BLOCKED/NO-GO','runtime':'NOT_RUN','build':'NOT_RUN'}; rc=1
    def cmd(name,args,timeout=30,data=None):
        p=subprocess.run(DOCKER+args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
        (out/(name+'.stdout')).write_bytes(p.stdout); (out/(name+'.stderr')).write_bytes(p.stderr); (out/(name+'.exit')).write_text(str(p.returncode))
        if p.returncode: raise ValueError(name+' failed')
        return p.stdout
    try:
        if hashlib.sha256(raw).hexdigest()!=EXPECTED: raise ValueError('snapshot mismatch')
        guard()
        base=json.loads(cmd('base',['image','inspect',BASE]))
        if len(base)!=1 or (base[0]['Os'],base[0]['Architecture'])!=('linux','arm64'): raise ValueError('base architecture')
        iid=out/'image.id'
        result['build']='ATTEMPTED'
        cmd('build',['build','--pull=false','--network=none','--platform=linux/arm64','--iidfile',str(iid),'-'],900,raw)
        image=iid.read_text().strip()
        import re
        if not re.fullmatch(r'sha256:[0-9a-f]{64}',image): raise ValueError('invalid image ID')
        receipt={'exit':0,'snapshot_sha256':EXPECTED,'image_id':image}
        (out/'receipt.json').write_text(json.dumps(receipt))
        for i in range(1,4):
            inspect=json.loads(cmd('inspect'+str(i),['image','inspect',image]))
            result.update(review(receipt,inspect,raw))
            (out/('inspect'+str(i)+'.json')).write_text(json.dumps(inspect))
        result.update(build='LOCAL_SUCCESS',installation='CANDIDATE_PASS'); rc=0
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e: result['error']=str(e)
    (out/'report.json').write_text(json.dumps(result,sort_keys=True)); (out/'status.json').write_text(json.dumps({'exit':rc,'production':'BLOCKED/NO-GO'}))
    files={p.name:p.read_bytes() for p in out.iterdir() if p.is_file()}
    with zipfile.ZipFile(out/'Evidence.zip','x',zipfile.ZIP_DEFLATED) as z:
        for n,b in sorted(files.items()): z.writestr(n,b)
        z.writestr('SHA256SUMS.txt',''.join(hashlib.sha256(b).hexdigest()+'  '+n+'\n' for n,b in sorted(files.items())))
    (out/'Evidence.zip.sha256').write_text(hashlib.sha256((out/'Evidence.zip').read_bytes()).hexdigest()+'  Evidence.zip\n')
    return rc
if __name__=='__main__': sys.exit(run(sys.argv[1],sys.argv[2]))
