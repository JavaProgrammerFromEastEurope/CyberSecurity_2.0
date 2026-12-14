"""Offline build readiness for the pinned local diagnostic only."""
import json, pathlib, sys, os, platform
from staging33 import stage

def prepare(root, destination, system, machine):
    if system != 'Linux' or machine not in ('aarch64','arm64'):
        raise ValueError('Ubuntu ARM64 required for build preparation')
    if any(os.environ.get(k) for k in ('DOCKER_HOST','DOCKER_CONTEXT')):
        raise ValueError('remote Docker override denied')
    result=stage(root,destination)
    result.update(build='NOT_RUN', target='linux/arm64', readiness='PASS')
    return result

if __name__=='__main__':
    if len(sys.argv)!=2: sys.exit(2)
    try:
        print(json.dumps(prepare(pathlib.Path(__file__).parent,sys.argv[1],platform.system(),platform.machine()),sort_keys=True))
    except (OSError,ValueError) as exc:
        print(json.dumps({'readiness':'FAIL','error':str(exc),'build':'NOT_RUN','production':'BLOCKED/NO-GO'}))
        sys.exit(1)
