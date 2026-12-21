#!/usr/bin/env python3
"""Manually authorized Ubuntu securityfs observation only. No installation or policy changes."""
import argparse,hashlib,json,os,platform,re,stat,sys
from pathlib import Path
TOKENS=('LAB_GATE11_INSTALLATION_ADMISSION_REVIEW_ONLY','LAB_TPM_UBUNTU_BOOT_REBIND','READONLY','MAC','LAB','SNAPSHOT','YES','LAB_TPM_UBUNTU_READONLY','LAB_TPM_UBUNTU_RETAINED_REVIEW','LAB_TPM_UBUNTU_GATE11_PREFLIGHT','LAB_TPM_UBUNTU_GATE11_PROVENANCE','LAB_GATE11_LOADED_POLICY_READONLY','LAB_GATE11_PRIVILEGED_LOADED_POLICY_OBSERVATION_ONLY')
PATHS=('/etc/apparmor.d/podman','/etc/apparmor.d/crun','/usr/bin/runc')
def require(ok,s):
    if not ok:raise ValueError(s)
def sha(b):return hashlib.sha256(b).hexdigest()
def read(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as h:
        s=os.fstat(h.fileno());require(stat.S_ISREG(s.st_mode),'NOT_REGULAR');b=h.read(limit+1);require(len(b)<=limit,'READ_LIMIT');return b
def identity():
    return {'boot':read('/proc/sys/kernel/random/boot_id',128).decode().strip(),'arch':platform.machine(),'dpkg_status':sha(read('/var/lib/dpkg/status',32*1024**2))}
def snapshot():
    identity_before=identity();files={p:sha(read(p,64*1024**2)) for p in PATHS};mount=read('/proc/self/mountinfo',262144).decode();matches=[l for l in mount.splitlines() if l.split(' - ',1)[0].split()[4]=='/sys/kernel/security'];require(len(matches)==1 and matches[0].split(' - ',1)[-1].split()[0]=='securityfs','SECURITYFS_REQUIRED');text=read('/sys/kernel/security/apparmor/profiles',65536).decode('utf-8','strict');require(identity()==identity_before,'IDENTITY_DRIFT');return {'identity':identity_before,'file_sha256':files,'mount':matches[0],'profiles':text,'profiles_sha256':sha(text.encode())}
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--request',type=Path,required=True);ap.add_argument('--request-sha256',required=True);a=ap.parse_args();require(sys.platform=='linux' and os.geteuid()==0,'MANUAL_UBUNTU_ROOT_REQUIRED');require(a.request.is_absolute() and not any(p.is_symlink() for p in (a.request,*a.request.parents)),'REQUEST_PATH');raw=read(a.request,65536);require(re.fullmatch('[a-f0-9]{64}',a.request_sha256) and sha(raw)==a.request_sha256,'REQUEST_PIN');req=json.loads(raw);require(req['schema']=='DAY04_GATE11_PRIVILEGED_LOADED_POLICY_REQUEST_V1' and re.fullmatch('[a-f0-9]{64}',req['nonce']) and set(req['expected_file_sha256'])==set(PATHS) and req['installation_authorized'] is False,'REQUEST_SCOPE');require(req['expected_identity']==identity(),'GUEST_BASELINE_CHANGED')
    with open('/dev/tty','r') as tty,open('/dev/tty','w') as prompt:
        for token in TOKENS:
            prompt.write('Fixed read-only Ubuntu securityfs observation; no policy or package changes. Type '+token+': ');prompt.flush();require(tty.readline().rstrip('\n')==token,'CONSENT_REQUIRED')
    before=snapshot();after=snapshot();require(before==after and before['identity']==req['expected_identity'] and before['file_sha256']==req['expected_file_sha256'],'GUEST_STATE_DRIFT')
    print(json.dumps({'schema':'DAY04_GATE11_PRIVILEGED_LOADED_POLICY_OBSERVATION_V1','nonce':req['nonce'],'request_sha256':sha(raw),'before':before,'after':after,'euid':os.geteuid(),'consents_completed':list(TOKENS),'classification':'PRIVILEGED_GUEST_OBSERVATION_NOT_ATTESTATION','loaded_policy_attested':False,'kernel_confinement_verified':False,'installation_authorized':False,'policy_changed':False,'runc_executed':False,'freshness':'NOT_ESTABLISHED'},sort_keys=True))
if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as ex:print(type(ex).__name__+': '+str(ex),file=sys.stderr);sys.exit(4)
