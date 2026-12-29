"""Read-only local Docker inventory; never deploys or modifies daemon."""
import os, platform, subprocess, json, sys, pathlib, hashlib, zipfile

def collect():
    if platform.system() != 'Linux' or platform.machine() != 'aarch64' or any(os.environ.get(k) for k in ('DOCKER_HOST','DOCKER_CONTEXT')):
        return {'status':'FAIL','reason':'local Linux ARM64 required','commands':[]}
    commands=[['docker','--host','unix:///var/run/docker.sock','version','--format','{{json .}}'],['docker','--host','unix:///var/run/docker.sock','info','--format','{{json .SecurityOptions}}'],['docker','--host','unix:///var/run/docker.sock','info','--format','{{.CgroupVersion}}'],['docker','compose','version'],['docker','buildx','version']]
    results=[]
    for cmd in commands:
        try:
            p=subprocess.run(cmd,capture_output=True,text=True,timeout=15)
            results.append(dict(command=cmd,exit=p.returncode,stdout=p.stdout,stderr=p.stderr))
        except (OSError,subprocess.TimeoutExpired) as e:
            results.append(dict(command=cmd,exit=124 if isinstance(e,subprocess.TimeoutExpired) else 1,error=str(e)))
    return {'status':'PASS' if all(r['exit']==0 for r in results) else 'FAIL','commands':results}

def main(output):
    report=collect(); report.update(production='BLOCKED/NO-GO',runtime='NOT_RUN',python=sys.version,output=str(pathlib.Path(output).resolve()))
    raw=json.dumps(report,indent=2).encode()
    with zipfile.ZipFile(output,'x',compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr('report.json',raw); z.writestr('SHA256SUMS.txt',hashlib.sha256(raw).hexdigest()+'  report.json\n')
    return int(report['status']!='PASS')
if __name__=='__main__': sys.exit(main(sys.argv[1]))
