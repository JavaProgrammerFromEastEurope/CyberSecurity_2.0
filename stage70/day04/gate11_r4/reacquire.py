#!/usr/bin/env python3
"""DAY04 R4: new read-only lab observations, never a replacement for lost original."""
from __future__ import annotations
import argparse, gzip, io, json, os, re, secrets, shutil, ssl, stat, subprocess, sys, tempfile, time, urllib.request, zipfile
from pathlib import Path
import raw_recovery as raw

LOST=raw.ORIGINAL.sha256
CHUNK=8_000_000
CAP=100_000_000
FPR='9DC858229FC7DD38854AE2D88D81803C0EBFCD88'
TOKENS=('READONLY','LAB','SNAPSHOT','YES','LAB_TPM_UBUNTU_RAW_EXPORT','LAB_GATE11_INSTALLATION_ADMISSION_REVIEW_ONLY')
SCHEMA='DAY04_R4_NEW_OBSERVATION_V1'
FIXED={'dpkg-status':'/var/lib/dpkg/status','os-release':'/usr/lib/os-release','boot-id':'/proc/sys/kernel/random/boot_id','apparmor-profiles':'/sys/kernel/security/apparmor/profiles','mountinfo':'/proc/self/mountinfo','podman-profile':'/etc/apparmor.d/podman','crun-profile':'/etc/apparmor.d/crun','runc-binary':'/usr/bin/runc'}
CACHE=re.compile(r'(?:ports\.ubuntu\.com_ubuntu-ports|archive\.ubuntu\.com_ubuntu|security\.ubuntu\.com_ubuntu|download\.docker\.com_linux_ubuntu)_dists_[a-z][a-z0-9-]*_InRelease')
NAME=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,180}')
HEX=re.compile(r'[a-f0-9]{64}')
need=raw.require
sha=raw.sha

def canonical(x):return (json.dumps(x,sort_keys=True,indent=2,ensure_ascii=True)+'\n').encode()
def blocked():return {'production':'BLOCKED/NO-GO','installation_authorized':False,'day05':'NOT_OPENED','historical_raw_sha256':LOST,'historical_raw_status':'UNAVAILABLE_REPORTED_BY_OPERATOR','historical_errors_retained':True,'freshness':'NOT_ESTABLISHED','independent_vendor_trust':False,'oci_closure_verified':False,'kernel_confinement_verified':False}

def read_observation(path,limit=32_000_000):
    # Fixed local observations only, including pseudo-files with st_size=0.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        a=os.fstat(f.fileno());need(stat.S_ISREG(a.st_mode),'OBS_NOT_REGULAR')
        data=f.read(limit+1);b=os.fstat(f.fileno())
        need(len(data)<=limit and (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns),'OBS_CHANGED_OR_LIMIT')
        return data

def parse_release(data):
    blocks=paragraphs(data);need(len(blocks)==1,'RELEASE_PARAGRAPH');return blocks[0]

def paragraphs(data):
    need(len(data)<=64_000_000,'CONTROL_LIMIT');out=[];cur={};last=None
    for line in data.decode('utf-8','strict').splitlines():
        if not line:
            if cur:out.append(cur);cur={};last=None
        elif line.startswith((' ','\t')):
            need(last is not None,'CONTROL_CONTINUATION');cur[last]+='\n'+line.strip()
        else:
            key,sep,val=line.partition(':');need(sep and re.fullmatch('[A-Za-z0-9-]+',key) and key not in cur,'CONTROL_FIELD');cur[key]=val.strip();last=key
    if cur:out.append(cur)
    return out

def exact_record(data,package,version,arch,installed=False):
    rows=[r for r in paragraphs(data) if r.get('Package')==package and r.get('Version')==version and r.get('Architecture')==arch and (not installed or r.get('Status')=='install ok installed')]
    need(len(rows)==1,'EXACT_PACKAGE_RECORD');return rows[0]

def collect(out,nonce,reader=read_observation,cache_dir=Path('/var/lib/apt/lists')):
    need(HEX.fullmatch(nonce),'NONCE');before={k:reader(FIXED[k]) for k in ('dpkg-status','boot-id','os-release')}
    osinfo=before['os-release'].decode('utf-8','strict');need(re.search(r'^ID="?ubuntu"?$',osinfo,re.M),'UBUNTU_REQUIRED')
    files=dict(before);errors={}
    for key,path in FIXED.items():
        if key in before:continue
        try:files[key]=reader(path)
        except (OSError,ValueError) as ex:errors[key]=type(ex).__name__
    try:
        names=sorted(p.name for p in cache_dir.iterdir() if CACHE.fullmatch(p.name));need(len(names)<=32,'APT_CACHE_COUNT')
        for name in names:
            try:files['apt-'+name]=reader(cache_dir/name,8_000_000)
            except (OSError,ValueError) as ex:errors['apt-'+name]=type(ex).__name__
    except (OSError,ValueError) as ex:errors['apt-cache']=type(ex).__name__
    need(all(reader(FIXED[k])==v for k,v in before.items()),'BASELINE_DRIFT')
    # Read policy a second time; matching observations are not kernel attestation.
    if 'apparmor-profiles' in files:
        try:need(reader(FIXED['apparmor-profiles'])==files['apparmor-profiles'],'POLICY_DRIFT')
        except (OSError,ValueError) as ex:del files['apparmor-profiles'];errors['apparmor-profiles']=type(ex).__name__
    return pack(out,files,dict(blocked(),schema=SCHEMA,classification='NEW_GUEST_READONLY_OBSERVATION_NOT_ATTESTATION',nonce=nonce,local_epoch=int(time.time()),errors=errors,loaded_policy_observation='READABLE' if 'apparmor-profiles' in files else 'UNREADABLE'))

def pack(out,files,receipt):
    need(receipt.get('schema')==SCHEMA and receipt.get('production')=='BLOCKED/NO-GO' and receipt.get('installation_authorized') is False,'RECEIPT_SCOPE')
    need(0<len(files)<=64 and sum(map(len,files.values()))<=CAP,'TOTAL_LIMIT')
    need(all(NAME.fullmatch(k) for k in files),'FILE_NAME')
    out=Path(out).absolute();need(out.parent.resolve()==out.parent,'OUTPUT_ALIAS');out.mkdir(mode=0o700,exist_ok=False)
    parts=[];records=[]
    for k,data in sorted(files.items()):
        records.append({'name':k,'size':len(data),'sha256':sha(data)})
        for off in range(0,max(1,len(data)),CHUNK):
            piece=data[off:off+CHUNK];n=f'NEW_RAW_PART_{len(parts):03d}.zip';buf=io.BytesIO()
            with zipfile.ZipFile(buf,'w',compression=zipfile.ZIP_STORED) as z:z.writestr('data.part',piece)
            blob=buf.getvalue();need(len(blob)<10_000_000,'PART_LIMIT');raw.write_new(out/n,blob)
            parts.append(dict(file=n,name=k,offset=off,size=len(piece),sha256=sha(piece),zip_size=len(blob),zip_sha256=sha(blob)))
    idx=canonical({'schema':SCHEMA,'receipt':receipt,'records':records,'parts':parts});raw.write_new(out/'NEW_RAW_INDEX.json',idx)
    return {'index_sha256':sha(idx),'parts':len(parts),'records':len(records),**blocked()}

def restore(root,pin,nonce):
    root=Path(root);idx=raw.regular(root/'NEW_RAW_INDEX.json',limit=1_000_000);need(HEX.fullmatch(pin) and sha(idx)==pin,'INDEX_PIN');x=raw.strict_json(idx)
    need(set(x)=={'schema','receipt','records','parts'} and x['schema']==SCHEMA,'INDEX_SCHEMA');r=x['receipt'];need(r.get('schema')==SCHEMA and r.get('nonce')==nonce and HEX.fullmatch(nonce) and all(r.get(k)==v for k,v in blocked().items()),'RECEIPT_SCOPE')
    records=x['records'];parts=x['parts'];need(0<len(records)<=64 and 0<len(parts)<=160,'RECORD_COUNT');data={}
    for row in records:
        n=row['name'];need(NAME.fullmatch(n) and n not in data and type(row['size']) is int and 0<=row['size']<=CAP and HEX.fullmatch(row['sha256']),'RECORD');data[n]=bytearray()
    need(sum(row['size'] for row in records)<=CAP,'TOTAL_LIMIT');sizes={r['name']:r['size'] for r in records};expected=[(r['name'],off,min(CHUNK,r['size']-off)) for r in records for off in range(0,max(1,r['size']),CHUNK)];need(len(expected)==len(parts),'PART_COUNT')
    for i,(p,(n,off,size)) in enumerate(zip(parts,expected)):
        need(p['file']==f'NEW_RAW_PART_{i:03d}.zip' and p['name']==n and p['offset']==off and p['size']==size and 0<p['zip_size']<10_000_000,'PART_ORDER')
        b=raw.regular(root/p['file'],p['zip_size'],9_999_999);need(sha(b)==p['zip_sha256'],'PART_ZIP_PIN')
        with zipfile.ZipFile(io.BytesIO(b)) as z:
            a=z.infolist();need(len(a)==1 and a[0].filename=='data.part' and a[0].file_size==size and a[0].compress_type==zipfile.ZIP_STORED and not stat.S_ISLNK(a[0].external_attr>>16),'PART_LAYOUT');need(z.testzip() is None,'PART_CRC');piece=z.read(a[0])
        need(sha(piece)==p['sha256'],'PART_PIN');data[n].extend(piece)
    need(all(len(data[r['name']])==r['size'] and sha(data[r['name']])==r['sha256'] for r in records),'RECORD_PIN')
    need({p.name for p in root.iterdir()}=={'NEW_RAW_INDEX.json',*(p['file'] for p in parts)},'EXTRA_FILES')
    return {k:bytes(v) for k,v in data.items()},r

def signature(inrelease,keyring,keypin,gpgv,fingerprint=FPR):
    need(HEX.fullmatch(keypin) and sha(keyring)==keypin,'KEYRING_PIN');need(re.fullmatch('[A-F0-9]{40}',fingerprint),'FPR')
    with tempfile.TemporaryDirectory(prefix='r4-gpgv-') as td:
        d=Path(td);(d/'keyring.gpg').write_bytes(keyring);(d/'InRelease').write_bytes(inrelease)
        p=subprocess.run([gpgv,'--homedir',td,'--keyring',str(d/'keyring.gpg'),'--status-fd','1','--output',str(d/'Release'),str(d/'InRelease')],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False)
        s=p.stdout.decode('utf-8','strict');valid=[l.split() for l in s.splitlines() if l.startswith('[GNUPG:] VALIDSIG ')]
        bad=('BADSIG','ERRSIG','EXPSIG','EXPKEYSIG','REVKEYSIG','NO_PUBKEY','KEYEXPIRED','SIGEXPIRED')
        need(p.returncode==0 and len(valid)==1 and len(valid[0])>=12 and valid[0][-1]==fingerprint and valid[0][9] in ('8','9','10') and not any(l.startswith('[GNUPG:] '+x) for x in bad for l in s.splitlines()),'SIGNATURE_REJECTED')
        return raw.regular(d/'Release',limit=2_000_000)

def select_signed(inrelease,index,keyring,keypin,suite,arch,version,status,gpgv,fingerprint=FPR):
    need(re.fullmatch('[a-z][a-z0-9-]{0,30}',suite) and arch in ('arm64','amd64') and re.fullmatch('[A-Za-z0-9.+:~_-]{1,128}',version),'PACKAGE_SCOPE')
    need(exact_record(status,'containerd.io',version,arch,True),'INSTALLED_RECORD')
    release=parse_release(signature(inrelease,keyring,keypin,gpgv,fingerprint));need(suite in (release.get('Suite'),release.get('Codename')) and arch in release.get('Architectures','').split() and 'stable' in release.get('Components','').split(),'RELEASE_SCOPE')
    expected='stable/binary-'+arch+'/Packages.gz';lines=[l.split() for l in release.get('SHA256','').splitlines() if l.strip()];matches=[l for l in lines if len(l)==3 and l[2]==expected];need(len(matches)==1,'INDEX_PATH');h,s,_=matches[0];need(HEX.fullmatch(h) and s.isdecimal() and len(index)==int(s) and sha(index)==h,'INDEX_SIGNED_PIN')
    with gzip.GzipFile(fileobj=io.BytesIO(index)) as g:payload=g.read(64_000_001)
    need(len(payload)<=64_000_000,'INDEX_DECOMPRESS_LIMIT');p=exact_record(payload,'containerd.io',version,arch)
    need(re.fullmatch(r'pool/[A-Za-z0-9_./+~:-]+\.deb',p['Filename']) and all(c not in ('','.','..') for c in p['Filename'].split('/')),'DEB_PATH');need(p['Size'].isdecimal() and 0<int(p['Size'])<=CAP and HEX.fullmatch(p['SHA256']),'DEB_METADATA');return release,p

def verify_chain(inrelease,index,deb,keyring,keypin,suite,arch,version,status,gpgv,fingerprint=FPR):
    release,p=select_signed(inrelease,index,keyring,keypin,suite,arch,version,status,gpgv,fingerprint)
    need(int(p['Size'])==len(deb) and sha(deb)==p['SHA256'],'DEB_SIGNED_PIN')
    return dict(blocked(),classification='SIGNED_VENDOR_BYTES_CANDIDATE_NOT_ADMISSION',signature_verified=True,release_sha256=sha(inrelease),index_sha256=sha(index),deb_sha256=sha(deb),keyring_sha256=keypin,expected_primary_fingerprint=fingerprint,suite=suite,architecture=arch,version=version,release_date=release.get('Date'),valid_until=release.get('Valid-Until'),installed_status_sha256=sha(status),dependency_fields={k:p.get(k,'') for k in ('Depends','Pre-Depends','Provides','Conflicts','Breaks','Replaces')})

BASE='https://download.docker.com/linux/ubuntu/'
CANDIDATE_PIN='a09e26b72228e330d55bf134b8eaca57365ef44bf70b8e27c5f55ea87a8b05e2'
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError('REDIRECT_DENIED')
def fetch(path,limit):
    need(re.fullmatch(r'(?:dists/[a-z][a-z0-9-]{0,30}/(?:InRelease|stable/binary-(?:arm64|amd64)/Packages\.gz)|pool/[A-Za-z0-9_./+~:-]+\.deb)',path) and all(t not in ('','.','..') for t in path.split('/')) and 0<limit<=CAP,'NETWORK_SCOPE')
    url=BASE+path;ctx=ssl.create_default_context();ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ctx));data=bytearray();start=time.monotonic()
    with op.open(urllib.request.Request(url,headers={'Accept-Encoding':'identity'}),timeout=15) as resp:
        need(resp.status==200 and resp.geturl()==url and resp.headers.get('Content-Encoding','identity')=='identity','HTTPS_RESPONSE')
        n=resp.headers.get('Content-Length');need(n is None or n.isdecimal() and int(n)<=limit,'HTTP_LENGTH')
        while True:
            need(time.monotonic()-start<180,'DOWNLOAD_DEADLINE');chunk=resp.read(min(65536,limit+1-len(data)))
            if not chunk:break
            data.extend(chunk);need(len(data)<=limit,'DOWNLOAD_LIMIT')
        need(n is None or int(n)==len(data),'HTTP_TRUNCATED')
    return bytes(data)
def acquire_vendor(files,receipt,out,suite,arch,version,keyring,gpgv,fetcher=fetch):
    need(re.fullmatch('[a-z][a-z0-9-]{0,30}',suite) and arch in ('arm64','amd64'),'PACKAGE_SCOPE');need(sha(keyring)==CANDIDATE_PIN,'CANDIDATE_KEY_PIN')
    status=files['dpkg-status'];exact_record(status,'containerd.io',version,arch,True)
    ir=fetcher('dists/'+suite+'/InRelease',2_000_000);rel=parse_release(signature(ir,keyring,CANDIDATE_PIN,gpgv))
    need(suite in (rel.get('Suite'),rel.get('Codename')) and arch in rel.get('Architectures','').split() and 'stable' in rel.get('Components','').split(),'RELEASE_SCOPE')
    idxpath='stable/binary-'+arch+'/Packages.gz';index=fetcher('dists/'+suite+'/'+idxpath,32_000_000)
    _,p=select_signed(ir,index,keyring,CANDIDATE_PIN,suite,arch,version,status,gpgv)
    deb=fetcher(p['Filename'],int(p['Size']));res=verify_chain(ir,index,deb,keyring,CANDIDATE_PIN,suite,arch,version,status,gpgv)
    data={'vendor-InRelease':ir,'vendor-Packages.gz':index,'vendor-containerd.deb':deb,'vendor-candidate-keyring.gpg':keyring,'dpkg-status':status,'vendor-review.json':canonical(res)}
    return pack(out,data,dict(blocked(),schema=SCHEMA,classification='VENDOR_SIGNED_CANDIDATE_BYTES_NOT_ADMISSION',nonce=receipt['nonce'],source_observation_sha256=sha(canonical(receipt)),local_epoch=int(time.time()),errors={},loaded_policy_observation='NOT_REVIEWED'))

def consent(tokens=TOKENS):
    with open('/dev/tty','r') as tty,open('/dev/tty','w') as w:
        for t in tokens:
            w.write('Authorized disposable Ubuntu lab; read only, no install. Type '+t+': ');w.flush();need(tty.readline().rstrip('\n')==t,'CONSENT_REQUIRED')

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='mode',required=True)
    q=sub.add_parser('challenge');q=sub.add_parser('collect');q.add_argument('--out',type=Path,required=True);q.add_argument('--nonce',required=True)
    q=sub.add_parser('review');q.add_argument('--parts',type=Path,required=True);q.add_argument('--index-sha256',required=True);q.add_argument('--nonce',required=True);q.add_argument('--out',type=Path,required=True)
    q=sub.add_parser('vendor-review');q.add_argument('--parts',type=Path,required=True);q.add_argument('--index-sha256',required=True);q.add_argument('--nonce',required=True);q.add_argument('--out',type=Path,required=True)
    for k in ('inrelease','packages','deb','keyring'):q.add_argument('--'+k,type=Path,required=True)
    for k in ('keyring-sha256','suite','arch','version'):q.add_argument('--'+k,required=True)
    q=sub.add_parser('vendor-acquire');q.add_argument('--parts',type=Path,required=True);q.add_argument('--index-sha256',required=True);q.add_argument('--nonce',required=True);q.add_argument('--out',type=Path,required=True)
    for k in ('suite','arch','version'):q.add_argument('--'+k,required=True)
    a=p.parse_args()
    if a.mode=='challenge':print(secrets.token_hex(32));return 0
    try:
        if a.mode=='collect':
            need(sys.platform=='linux','UBUNTU_REQUIRED');consent();res=collect(a.out,a.nonce)
        else:
            files,receipt=restore(a.parts,a.index_sha256,a.nonce);res=dict(blocked(),classification='NEW_OBSERVATION_INTEGRITY_ONLY',records=len(files),index_sha256=a.index_sha256,nonce=a.nonce,loaded_policy_observation=receipt['loaded_policy_observation'],errors=receipt['errors'])
            if a.mode=='vendor-acquire':
                consent(('READONLY','LAB','SNAPSHOT','YES','LAB_GATE11_VENDOR_BUNDLE_REVIEW','LAB_GATE11_VENDOR_NETWORK_DOWNLOAD_ONLY'));gpgv=shutil.which('gpgv');need(gpgv is not None,'GPGV_REQUIRED');res=acquire_vendor(files,receipt,a.out,a.suite,a.arch,a.version,raw.regular(Path(__file__).with_name('vendor-candidate-keyring.gpg'),limit=2_000_000),gpgv)
            elif a.mode=='vendor-review':
                gpgv=shutil.which('gpgv');need(gpgv is not None,'GPGV_REQUIRED');res=verify_chain(raw.regular(a.inrelease,limit=2_000_000),raw.regular(a.packages,limit=32_000_000),raw.regular(a.deb),raw.regular(a.keyring,limit=2_000_000),a.keyring_sha256,a.suite,a.arch,a.version,files['dpkg-status'],gpgv)
            if a.mode!='vendor-acquire':raw.write_new(a.out,canonical(res))
        print(json.dumps(res,indent=2,sort_keys=True))
    except (OSError,ValueError,TypeError,KeyError,AttributeError,zipfile.BadZipFile,subprocess.SubprocessError) as ex:print('BLOCKED: '+type(ex).__name__+': '+str(ex),file=sys.stderr)
    return 4
if __name__=='__main__':sys.exit(main())
