"""Local offline qualification; no deployment or daemon mutation."""
import hashlib,json,os,pathlib,platform,subprocess,sys,time,zipfile,tempfile

def main(root, historical, output, pin):
    root=pathlib.Path(root); output=pathlib.Path(output)
    logs={}; report={'production':'BLOCKED/NO-GO','runtime':'NOT_RUN','python':sys.version,'platform':"-".join(os.uname()[:]),'release_sha256':pin,'output':str(output.resolve()),'runs':[]}
    env=dict(os.environ,HISTORICAL_ZIP=str(pathlib.Path(historical).resolve()))
    for i in range(3):
        start=time.monotonic()
        try:
            p=subprocess.run([sys.executable,'-B','-W','error','-m','unittest','-v'],cwd=root,env=env,capture_output=True,timeout=180)
            code=p.returncode; stdout=p.stdout; stderr=p.stderr
        except subprocess.TimeoutExpired as e:
            code=124; stdout=e.stdout or b''; stderr=e.stderr or b''
        except OSError as e:
            code=1; stdout=b''; stderr=str(e).encode()
        logs['run%d.stdout'%i]=stdout; logs['run%d.stderr'%i]=stderr
        report['runs'].append({'exit':code,'seconds':time.monotonic()-start})
    report['status']='PASS' if all(r['exit']==0 for r in report['runs']) else 'FAIL'
    logs['report.json']=json.dumps(report,indent=2).encode()
    with zipfile.ZipFile(output,'x',compression=zipfile.ZIP_DEFLATED) as z:
        for name,data in logs.items(): z.writestr(name,data)
        z.writestr('SHA256SUMS.txt',''.join(hashlib.sha256(data).hexdigest()+'  '+name+'\n' for name,data in sorted(logs.items())))
    return 0 if report['status']=='PASS' else 1
if __name__=='__main__':
    sys.exit(main(*sys.argv[1:]))
