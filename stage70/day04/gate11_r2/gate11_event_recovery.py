"""Read-only retained Gate11 event intake, key inspection and offline vendor review.
Never admits installation, runtime or production; public fingerprint is not approval.
"""
import base64, hashlib, io, json, os, re, stat, subprocess, tempfile, zipfile
from pathlib import Path, PurePosixPath
OUTER='c528d1d1cc36c4c1363cc3dc06033db3edaa8c923e332e0e021c485b71a4f600'
EVENT='af036b9d1dc883e2277cdd2a4d01a6a08d6812f3fe6b6daeaead64662aac246f'
RUN='DAY04_GATE11_VENDOR_RECOVERY_y3v8mgbb'
PREFIX='PREFLIGHT_EVIDENCE/'+RUN+'/'
PRIMARY='9DC858229FC7DD38854AE2D88D81803C0EBFCD88'
SUBKEY='D3306A018370199E527AE7997EA0A9C3F273FCD8'
KEY_PIN='a09e26b72228e330d55bf134b8eaca57365ef44bf70b8e27c5f55ea87a8b05e2'
ASC_PIN='1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570'
BLOCKERS={'INDEPENDENT_PROTECTED_CHECKPOINT_NOT_COMMISSIONED','FRESH_GUEST_BASELINE_AND_LOADED_POLICY_NOT_ATTESTED','INSTALLATION_EXECUTOR_NOT_ADMITTED','OCI_IMAGE_AND_RUNTIME_ADMISSION_NOT_ESTABLISHED','INDEPENDENT_FRESHNESS_NOT_ESTABLISHED','CONTAINERD.IO_SIGNED_CONTENT_NOT_VERIFIED'}
def need(ok,why):
    if not ok: raise ValueError(why)
def sha(b): return hashlib.sha256(b).hexdigest()
def strict(b):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,'DUPLICATE_JSON_KEY');d[k]=v
        return d
    def reject(s): raise ValueError('NONFINITE_JSON')
    return json.loads(b,object_pairs_hook=pairs,parse_constant=reject)
def archive(b):
    with zipfile.ZipFile(io.BytesIO(b)) as z:
        infos=z.infolist();names=[i.filename for i in infos]
        need(len(names)==len(set(names))<=10000,'ZIP_NAMES')
        need(sum(i.file_size for i in infos)<=200_000_000,'ZIP_BUDGET')
        for i in infos:
            n=i.filename;p=PurePosixPath(n)
            need(not p.is_absolute() and '..' not in p.parts and '\\' not in n and not stat.S_ISLNK(i.external_attr>>16),'ZIP_PATH')
        need(z.testzip() is None,'ZIP_CRC')
        return {i.filename:z.read(i) for i in infos if not i.is_dir()}
def manifest(files,name,prefix='',count=None):
    seen=set()
    for line in files[name].decode('utf-8').splitlines():
        h,n=line.split('  ',1);k=prefix+n
        need(re.fullmatch('[a-f0-9]{64}',h) and k not in seen and k!=name and k in files and sha(files[k])==h,'MANIFEST_ENTRY');seen.add(k)
    need(seen==set(files)-{name} and (count is None or len(seen)==count),'MANIFEST_COVERAGE')
    return len(seen)
def parse_fingerprints(b):
    prim=[];subs=[];pending=None
    for l in b.decode('utf-8','strict').splitlines():
        f=l.split(':');typ=f[0]
        if typ in ('pub','sub'):
            need(pending is None and len(f)>9 and f[1] not in ('r','e','d','i'),'KEY_STATUS');pending=typ
        elif typ=='fpr':
            need(pending is not None and len(f)>9 and re.fullmatch('[A-F0-9]{40}',f[9]),'KEY_FPR');(prim if pending=='pub' else subs).append(f[9]);pending=None
    need(pending is None and prim==[PRIMARY] and subs==[SUBKEY],'KEY_FINGERPRINT_MISMATCH')
    return {'primary':prim[0],'subkeys':subs,'classification':'PUBLIC_FINGERPRINT_MATCH_NOT_INDEPENDENT_APPROVAL','independent_approval':False,'revocation_currently_verified':False}
def inspect_key(key,binary):
    binary=Path(binary);need(binary.is_absolute() and binary.is_file() and os.access(binary,os.X_OK),'GPG_BINARY')
    need(sha(key)==ASC_PIN,'CANDIDATE_KEY_PIN')
    with tempfile.TemporaryDirectory(prefix='day04_gpg_inspect_') as td:
        d=Path(td);d.chmod(0o700);p=d/'candidate.asc';p.write_bytes(key)
        q=subprocess.run([str(binary),'--no-options','--homedir',td,'--batch','--no-auto-key-retrieve','--with-colons','--with-fingerprint','--show-keys',str(p)],stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
        need(q.returncode==0,'GPG_INSPECTION_FAILED');return dict(parse_fingerprints(q.stdout),gpg_sha256=sha(binary.read_bytes()),stdout=q.stdout.decode(),stderr=q.stderr.decode(errors='replace'),exitcode=q.returncode)
def reconcile(outer):
    need((len(outer),sha(outer))==(195110,OUTER),'OUTER_PIN');o=archive(outer);n='Events/'+RUN+'.zip';b=o[n];need(sha(b)==EVENT,'EVENT_PIN');z=archive(b);need(set(o)==set(z)|{n} and all(o[k]==v for k,v in z.items()),'EVENT_MIRROR');count=manifest(z,PREFIX+'SHA256SUMS.txt',PREFIX,68)
    def get(n): return strict(z[PREFIX+n])
    report=get('report.json');disp=get('GATE11_INSTALLATION_DISPOSITION.json');policy=get('LOADED_POLICY_REVIEW.json');fresh=get('FRESHNESS_ADMISSION.json');oci=get('OCI_DEPENDENCY_INVENTORY.json');key=get('VENDOR_KEY_OBSERVATION.json');fetch=get('VENDOR_KEY_FETCH.json');request=get('LOADED_POLICY_REQUEST.json');receipt=get('LOADED_POLICY_SSH_RECEIPT.json');raw=z[PREFIX+'LOADED_POLICY_SSH.stdout'];guest=strict(raw)
    need(report['exitcode']==4 and report['production']=='BLOCKED/NO-GO' and report['day05']=='NOT_OPENED' and report['independent_prerequisites']=='0/6','REPORT_STATE')
    need(disp['installation_authorized'] is False and disp['mutation_dispatched'] is False and disp['gate11']==0 and set(disp['blockers'])==BLOCKERS and disp['loaded_policy_observation']==policy,'DISPOSITION')
    need(receipt['exitcode']==0 and receipt['reason']=='EXIT' and receipt['stderr']=='' and receipt['stdout_size']==len(raw) and receipt['stdout_sha256']==sha(raw) and request['nonce']==receipt['nonce']==guest['nonce'] and request['payload_sha256']==receipt['payload_sha256'] and request['expected']==guest['before']==guest['after'],'SSH_BINDING')
    need(guest['profiles']['state']=='UNREADABLE' and policy['profiles_state']=='UNREADABLE' and policy['loaded_names']=={} and policy['loaded_count']==0 and policy['loaded_policy_attested'] is False and policy['kernel_confinement_verified'] is False and guest['policy_changed'] is False and guest['runc_executed'] is False,'POLICY_FALSE_CLAIM')
    need(policy['current_file_matches']=={k:v['file']['sha256'] for k,v in guest['files'].items()},'POLICY_FILE_BINDING')
    asc=z[PREFIX+'vendor-network-key.asc'];bin_key=z[PREFIX+'vendor-candidate-keyring.gpg'];need(sha(asc)==ASC_PIN==key['network_key_sha256']==fetch['sha256'] and sha(bin_key)==KEY_PIN==key['keyring_sha256'] and fetch['exitcode']==0 and fetch['bytes']==len(asc) and key['independent_approval'] is False and key['installation_authorized'] is False,'KEY_BINDING')
    lines=asc.decode('ascii').splitlines();i=lines.index('');body=[x for x in lines[i+1:-1] if not x.startswith('=')];need(base64.b64decode(''.join(body),validate=True)==bin_key,'KEY_ARMOR_BINDING')
    need(fresh['freshness']=='NOT_ESTABLISHED' and fresh['installation_authorized'] is False and len(fresh['releases'])==3 and all(x['signed_expiry_present'] is False and x['valid_until']=='' for x in fresh['releases']),'FRESHNESS')
    need(oci['closure_verified'] is False and oci['installation_authorized'] is False and oci['package_count']==len(oci['packages'])==20,'OCI_STATE')
    names=[x['record']['package'] for x in oci['packages']];need(len(set(names))==20,'OCI_DUPLICATE')
    matrix=get('SEQUENTIAL_MATRIX.json');need(matrix['exitcode']==4 and matrix['sequence_complete'] is False and len(matrix['checks'])==18 and [x['id'] for x in matrix['checks']]==list(range(1,19)) and sum(x['passed']==x['required'] for x in matrix['checks'])==10,'MATRIX')
    return dict(classification='RETAINED_EVENT_RECONCILED_NOT_LIVE_ATTESTATION',outer_sha256=OUTER,event_sha256=EVENT,manifest_checks=count,mirrored_files=len(z),key_sha256=KEY_PIN,network_key_sha256=ASC_PIN,public_reference_fingerprint=PRIMARY,key_approval=False,loaded_policy='UNREADABLE',kernel_confinement_verified=False,guest_identity=request['expected'],oci_inventory_count=len(names),oci_inventory_packages=names,oci_dependency_closure=False,oci_required_next=oci['required_next'],freshness='NOT_ESTABLISHED',signed_expiry_missing=3,gate11=0,matrix_groups='10/18',independent_prerequisites='0/6',installation_authorized=False,mutation_dispatched=False,production='BLOCKED/NO-GO',day05='NOT_OPENED',blockers=sorted(BLOCKERS))
def offline_vendor(root,pin,binary,guest,zstd,consent):
    """Use inherited verifier, with exact separately approved policy and local bytes; never installation."""
    import gate11_vendor as v
    p,key,pbytes=v.policy(root,pin,binary);need(p['fingerprint']==PRIMARY and p['keyring_sha256']==KEY_PIN and p['network_key_sha256']==ASC_PIN,'RETAINED_CANDIDATE_NOT_APPROVED')
    consent('LAB_GATE11_VENDOR_BUNDLE_REVIEW');consent('LAB_GATE11_VENDOR_OFFLINE_SIGNED_CONTENT_REVIEW_ONLY')
    root=Path(root);signed=v.f.read_file(root,'vendor.InRelease',2*1024**2);body,sig=v.f.gpg_verify(signed,key,p['fingerprint'],binary);h,n=v.index_pin(body);idx=v.f.read_file(root,'vendor.Packages',n);row=v.select_package(idx,h,n);pkg=v.f.read_file(root,v.DEB_NAME,row['size']);v.g.verify_deb(pkg,row);content=v.g.content_review(pkg,row,guest['files'],zstd);match=v.a.exact_matches(content,'containerd.io')
    return dict(classification='OFFLINE_VENDOR_SIGNED_BYTES_NOT_FRESHNESS',signature=sig,package=row,content=content,provenance=match,policy_sha256=sha(pbytes),freshness='NOT_ESTABLISHED',independent_approval_not_automatically_established=True,installation_authorized=False,production='BLOCKED/NO-GO')

def policy_request(outer,nonce):
    need(re.fullmatch('[a-f0-9]{64}',nonce),'CHALLENGE');r=reconcile(outer);z=archive(outer);policy=strict(z[PREFIX+'LOADED_POLICY_REVIEW.json']);identity={k:r['guest_identity'][k] for k in ('boot','arch','dpkg_status')};return dict(schema='DAY04_GATE11_PRIVILEGED_LOADED_POLICY_REQUEST_V1',nonce=nonce,source_event_sha256=EVENT,expected_identity=identity,expected_file_sha256=policy['current_file_matches'],classification='MANUAL_READONLY_REQUEST_NOT_FRESHNESS',installation_authorized=False)

def review_privileged(outer,request_bytes,receipt_bytes,request_pin):
    from guest_loaded_policy_observe import TOKENS
    need(sha(request_bytes)==request_pin,'REQUEST_PIN');req=strict(request_bytes);v=strict(receipt_bytes)
    need(req==policy_request(outer,req['nonce']),'REQUEST_SCOPE')
    need(v['schema']=='DAY04_GATE11_PRIVILEGED_LOADED_POLICY_OBSERVATION_V1' and v['nonce']==req['nonce'] and v['request_sha256']==request_pin and type(v['euid']) is int and v['euid']==0 and v['consents_completed']==list(TOKENS),'OBSERVATION_BINDING')
    need(all(v[k] is False for k in ('loaded_policy_attested','kernel_confinement_verified','installation_authorized','policy_changed','runc_executed')) and v['freshness']=='NOT_ESTABLISHED','OBSERVATION_FALSE_CLAIM')
    b=v['before'];need(b==v['after'] and b['identity']==req['expected_identity'] and b['file_sha256']==req['expected_file_sha256'],'OBSERVATION_DRIFT');text=b['profiles'];need(isinstance(text,str) and len(text.encode())<=65536 and sha(text.encode())==b['profiles_sha256'],'PROFILE_STREAM');mount=b['mount'];need(mount.split(' - ',1)[0].split()[4]=='/sys/kernel/security' and mount.split(' - ',1)[1].split()[0]=='securityfs','SECURITYFS_REQUIRED');names={}
    for line in text.splitlines():
        m=re.fullmatch(r'(podman|crun) \((enforce|complain|unconfined|kill|default_allow|prompt)\)',line)
        if m:need(m[1] not in names,'PROFILE_DUPLICATE');names[m[1]]=m[2]
    return dict(classification='PRIVILEGED_GUEST_REPORTED_NAMES_ONLY_NOT_ATTESTATION',loaded_names=names,loaded_policy_attested=False,kernel_confinement_verified=False,installation_authorized=False,freshness='NOT_ESTABLISHED')
