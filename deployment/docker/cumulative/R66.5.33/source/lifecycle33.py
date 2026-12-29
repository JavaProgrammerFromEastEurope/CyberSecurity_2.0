"""Read-only qualification and bounded diagnostic evidence."""
import argparse, hashlib, json, os, pathlib, platform, subprocess, zipfile
from installer33 import qualify

def run(root, output, mode):
    report = {'mode': mode, 'production':'BLOCKED/NO-GO', 'runtime':'NOT_RUN', 'platform':"-".join(os.uname()[:])}
    try:
        report.update(qualify(root))
        if mode == 'doctor':
            if platform.system() != 'Linux' or platform.machine() != 'aarch64' or os.environ.get('DOCKER_HOST') or os.environ.get('DOCKER_CONTEXT'):
                raise ValueError('local Linux ARM64 context required')
            result = subprocess.run(['docker','--host','unix:///var/run/docker.sock','version','--format','{{json .}}'], capture_output=True, text=True, timeout=15, check=True)
            report['docker_version'] = json.loads(result.stdout)
        elif mode != 'check':
            raise ValueError('unsupported mode')
        report['status']='PASS'
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        report['status']='FAIL'; report['error']=str(exc)
    raw=(json.dumps(report,sort_keys=True)+'\n').encode()
    with zipfile.ZipFile(output,'x',compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr('report.json',raw)
        z.writestr('SHA256SUMS.txt',hashlib.sha256(raw).hexdigest()+'  report.json\n')
    return 0 if report['status']=='PASS' else 1

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('mode',choices=['check','doctor']); p.add_argument('output'); a=p.parse_args()
    raise SystemExit(run(pathlib.Path(__file__).parent,a.output,a.mode))
