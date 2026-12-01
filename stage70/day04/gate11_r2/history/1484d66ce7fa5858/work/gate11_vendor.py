"""Gate 11 vendor and loaded-policy recovery. Download/read only; never authorize installation."""
import base64, binascii, hashlib, io, json, os, re, secrets, ssl, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path
import gate11_admission as a
import gate11_acquisition as g
import gate11_provenance as gp
import installed_baseline as ib
import evidence_intake as e
import freshness as f
import external_trust as ext
import current_index as ci
import raw_evidence as raw
import retained_dpkg as deb
import closure as clo
need=e.need
BASE='https://download.docker.com/linux/ubuntu/'
DIST='dists/stonking/'
INDEX='stable/binary-arm64/Packages'
VERSION=g.CONTAINERD
DEB_NAME='containerd.io_'+VERSION+'_arm64.deb'
DEB_PATHS=(DIST+'pool/stable/arm64/'+DEB_NAME,'pool/stable/arm64/'+DEB_NAME)
APP_PIN='87005415345194c43dbf30c03480b3dd9fc2e84f962bf2ddb821d4cdd0e7223a'
OUTER_PIN='c8bb9101d079caa3523b02dc2aaebb800bb3890a78e9b1085585e2ccaf43c910'
EVENT_PIN='f7b0a694df876096633a8ba38d32c2e389d9dc1777733e0f6f944bd03b064059'
AUDIT_PIN='e85ab1895d9a9e99d1c2c26c0d3e2da50600f6e364ea307ad9bce8b99521ab71'
RUN='DAY04_GATE11_ADMISSION_xlw3260h'
MIRROR='DAY04_APPARMOR_MIRROR_QxbySO'
OLD='DAY04_GATE11_ADMISSION_5bxr28a1'
POLICY_PATHS=('/etc/apparmor.d/podman','/etc/apparmor.d/crun','/usr/bin/runc')
TOKENS=gp.TOKENS+('LAB_GATE11_LOADED_POLICY_READONLY',)

def intake(outer,event,audit,package,guest,record,zstd=None):
    need((len(outer),e.sha(outer))==(706537,OUTER_PIN) and (len(event),e.sha(event))==(89667,EVENT_PIN) and e.sha(audit)==AUDIT_PIN and (len(package),e.sha(package))==(367038,APP_PIN),'APPARMOR_SUCCESS_PIN')
    archive=e.archive(outer);report=e.strict(audit);counts=0;mirrors=0
    for n in (RUN,OLD,MIRROR):
        b=archive['Events/'+n+'.zip'];z=e.archive(b);p=n+'/' if n==MIRROR else 'PREFLIGHT_EVIDENCE/'+n+'/'
        if n==MIRROR:
            seen=set()
            for line in z[p+'SHA256SUMS.txt'].decode().splitlines():
                h,name=line.split('  ',1);need(name.startswith('./'),'MIRROR_PATH');k=p+name[2:];need(k not in seen and e.sha(z[k])==h,'MIRROR_HASH');seen.add(k)
            need(set(z)==seen|{p+'SHA256SUMS.txt'},'MIRROR_COVERAGE');count=len(seen);prefix='Events/'
        else:count=e.manifest(z,p+'SHA256SUMS.txt');prefix=''
        need(all(archive[prefix+k]==v for k,v in z.items()),'MIRROR_BYTES');need(report['events'][n]==dict(size=len(b),sha256=e.sha(b),manifest_checks=count,mirrored_files=len(z)),'AUDIT_EVENT');counts+=count;mirrors+=len(z)
        if n==RUN:need(b==event,'SUCCESS_EVENT')
    need((counts,mirrors)==(125,128),'APPARMOR_MANIFEST');z=e.archive(event);p='PREFLIGHT_EVIDENCE/'+RUN+'/';get=lambda n:e.strict(z[p+n]);disp=get('GATE11_INSTALLATION_DISPOSITION.json');need(disp==report['disposition'] and disp['manual_review'] is True and disp['installation_authorized'] is False,'APPARMOR_DISPOSITION')
    need(record==get('APPARMOR_SIGNED_INDEX_RECORD.json')==report['signed_row'],'APPARMOR_SIGNED_ROW');receipt=get('APPARMOR_DEB_SEGMENTS.json');s='Events/'+RUN+'_APPARMOR_SEGMENTS/';need(archive[s+'apparmor_deb_Packages.receipt.json']==z[p+'APPARMOR_DEB_SEGMENTS.json'],'APPARMOR_SEGMENT_RECEIPT')
    with tempfile.TemporaryDirectory(prefix='day04_app_replay_') as td:
        d=Path(td)
        for part in receipt['parts']:raw.put(d/part['name'],archive[s+part['name']])
        need(ci.restore_index(d,receipt)==package,'APPARMOR_SEGMENT_BYTES')
    # The archived signed row is pinned in the previous release. Fresh GPGV review remains separate.
    g.verify_deb(package,record);match=a.exact_matches(report['content'],'apparmor');need(match==disp['provenance']['apparmor'] and dict(match,signed_package=record,deb_sha256=APP_PIN)==get('APPARMOR_SIGNED_CONTENT_REVIEW.json'),'APPARMOR_REVIEW')
    if zstd is not None:need(a.exact_matches(g.content_review(package,record,guest['files'],zstd),'apparmor')==match,'APPARMOR_CONTENT_RECHECK')
    return match,dict(classification='RETAINED_SIGNED_PACKAGE_MATCH_NOT_LOADED_POLICY',manifest_checks=counts,mirrors=mirrors,deb_sha256=APP_PIN,installation_authorized=False,profile_source_flags='unconfined',kernel_confinement_verified=False,content_rechecked=zstd is not None)

def armor(b):
    need(0<len(b)<=2*1024**2,'KEY_SIZE');lines=b.decode('ascii').splitlines();need(lines and lines[0]=='-----BEGIN PGP PUBLIC KEY BLOCK-----' and lines[-1]=='-----END PGP PUBLIC KEY BLOCK-----','ARMOR');i=1
    while i<len(lines) and lines[i]:need(re.fullmatch(r'[A-Za-z][A-Za-z0-9-]*: [ -~]+',lines[i]) is not None,'ARMOR_HEADER');i+=1
    need(i<len(lines)-2,'ARMOR_BODY');body=lines[i+1:-1];crc=None
    if body[-1].startswith('='):crc=base64.b64decode(body.pop()[1:],validate=True)
    need(body and all(re.fullmatch('[A-Za-z0-9+/]+={0,2}',x) for x in body),'ARMOR_BASE64');decoded=base64.b64decode(''.join(body),validate=True);need(decoded,'ARMOR_EMPTY')
    if crc is not None:
        c=0xB704CE
        for x in decoded:
            c^=x<<16
            for _ in range(8):
                c<<=1
                if c&0x1000000:c^=0x1864CFB
        need(len(crc)==3 and crc==c.to_bytes(3,'big'),'ARMOR_CRC')
    return decoded

def policy(root,pin,binary):
    root=Path(root);need(root.is_absolute() and not any(q.is_symlink() for q in (root,*root.parents)),'VENDOR_ROOT');b=f.read_file(root,'vendor-policy.json',65536);need(f.hex64(pin) and e.sha(b)==pin,'VENDOR_POLICY_PIN');p=e.strict(b);f.exact(p,'schema keyring_sha256 network_key_sha256 fingerprint gpgv_sha256 origin suite component');need(p['schema']=='DAY04_GATE11_VENDOR_DOWNLOAD_POLICY_V2' and (p['origin'],p['suite'],p['component'])==('Docker','stonking','stable') and all(f.hex64(p[x]) for x in ('keyring_sha256','network_key_sha256','gpgv_sha256')) and re.fullmatch('[A-F0-9]{40}',p['fingerprint']) and e.sha(Path(binary).read_bytes())==p['gpgv_sha256'],'VENDOR_POLICY');k=f.read_file(root,'vendor-keyring.gpg',2*1024**2);need(e.sha(k)==p['keyring_sha256'],'VENDOR_KEY_PIN');return p,k,b

def allowed(path):return path in ('gpg',DIST+'InRelease',DIST+INDEX,*DEB_PATHS)
def fetch_direct(path,limit,exact):
    need(allowed(path) and type(limit) is int and 0<limit<=g.LIMIT and type(exact) is bool,'VENDOR_SCOPE');url=BASE+path;ctx=ssl.create_default_context();ctx.minimum_version=ssl.TLSVersion.TLSv1_2;need(ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED,'TLS_POLICY');op=urllib.request.build_opener(urllib.request.ProxyHandler({}),ext.NoRedirect(),urllib.request.HTTPSHandler(context=ctx));b=bytearray();start=time.monotonic()
    with op.open(urllib.request.Request(url,headers={'Accept-Encoding':'identity'}),timeout=15) as resp:
        need(resp.status==200 and resp.geturl()==url and resp.headers.get('Content-Encoding','identity')=='identity','VENDOR_HTTPS');n=resp.headers.get('Content-Length');need(n is None or n.isdecimal() and 0<int(n)<=limit and (not exact or int(n)==limit),'VENDOR_LENGTH')
        while True:
            need(time.monotonic()-start<=150,'VENDOR_DEADLINE');chunk=resp.read(min(65536,limit+1-len(b)))
            if not chunk:break
            b.extend(chunk);need(len(b)<=limit,'VENDOR_LIMIT')
    need(len(b)>0 and (not exact or len(b)==limit),'VENDOR_TRUNCATED');return bytes(b)

def fetch(path,limit,exact,out,label):
    need(allowed(path),'VENDOR_SCOPE');code='import sys;sys.path.insert(0,sys.argv[1]);import gate11_vendor as v;sys.stdout.buffer.write(v.fetch_direct(sys.argv[2],int(sys.argv[3]),sys.argv[4]=="1"))';argv=[sys.executable,'-I','-B','-c',code,str(Path(__file__).parent),path,str(limit),str(int(exact))]
    try:q=subprocess.run(argv,stdin=subprocess.DEVNULL,capture_output=True,timeout=165);b=q.stdout;err=q.stderr;rc=q.returncode
    except subprocess.TimeoutExpired as ex:b=ex.stdout or b'';err=ex.stderr or b'';rc=124
    raw.put(out/(label+'.stderr'),err);raw.write_json(out/(label+'.json'),dict(url=BASE+path,exitcode=rc,bytes=len(b),sha256=e.sha(b),installation_authorized=False));need(rc==0,'VENDOR_HTTPS_WORKER:'+label+':'+err.decode(errors='replace')[-1000:]);need(0<len(b)<=limit and (not exact or len(b)==limit),'VENDOR_WORKER_SIZE');return b

def index_pin(body):
    rows=list(deb.records(body));need(len(rows)==1 and rows[0].get(b'Origin')==b'Docker' and rows[0].get(b'Suite')==rows[0].get(b'Codename')==b'stonking' and b'arm64' in rows[0].get(b'Architectures',b'').split() and b'stable' in rows[0].get(b'Components',b'').split(),'VENDOR_RELEASE_IDENTITY');matches=[];active=False;headers=0
    for line in body.splitlines():
        if not line.startswith((b' ',b'\t')):active=line==b'SHA256:';headers+=int(active)
        elif active:
            x=line.split()
            if len(x)==3 and x[2]==INDEX.encode():matches.append(x)
    need(headers==1 and len(matches)==1,'VENDOR_INDEX_PIN');h,s,_=matches[0];need(re.fullmatch(rb'[a-f0-9]{64}',h) and s.isdigit() and 0<int(s)<=g.LIMIT,'VENDOR_INDEX_PIN');return h.decode(),int(s)

def select_package(idx,pin,size):
    need(len(idx)==size and e.sha(idx)==pin,'VENDOR_INDEX_BYTES');rows=[x for x in clo.control_records(idx) if (x.get('Package'),x.get('Version'),x.get('Architecture'))==('containerd.io',VERSION,'arm64')];need(len(rows)==1,'VENDOR_EXACT_VERSION_UNAVAILABLE');x=rows[0];name=x['Filename'];need(name in DEB_PATHS,'VENDOR_DEB_PATH');p=g.row(dict(x,Filename=name.removeprefix(DIST)),'vendor/Packages',False);p['filename']=name;return p

def observe_key(out,consent):
    consent('LAB_GATE11_VENDOR_KEY_OBSERVATION_ONLY');b=fetch('gpg',2*1024**2,False,out,'VENDOR_KEY_FETCH');raw.put(out/'vendor-network-key.asc',b);key=armor(b);raw.put(out/'vendor-candidate-keyring.gpg',key);v=dict(classification='UNTRUSTED_VENDOR_KEY_CANDIDATE_ONLY',network_key_sha256=e.sha(b),keyring_sha256=e.sha(key),independent_approval=False,installation_authorized=False);raw.write_json(out/'VENDOR_KEY_OBSERVATION.json',v);return v

def acquire(root,pin,binary,guest,zstd,out,events,consent):
    p,key,pbytes=policy(root,pin,binary);consent('LAB_GATE11_VENDOR_BUNDLE_REVIEW');consent('LAB_GATE11_VENDOR_DOWNLOAD_ONLY');raw.put(out/'vendor-policy.json',pbytes);raw.put(out/'vendor-keyring.gpg',key);b=fetch('gpg',2*1024**2,False,out,'VENDOR_KEY_FETCH');raw.put(out/'vendor-network-key.asc',b);need(e.sha(b)==p['network_key_sha256'] and armor(b)==key,'VENDOR_NETWORK_KEY_CHANGED')
    signed=fetch(DIST+'InRelease',2*1024**2,False,out,'VENDOR_RELEASE_FETCH');raw.put(out/'vendor.InRelease',signed);body,sig=f.gpg_verify(signed,key,p['fingerprint'],binary);h,n=index_pin(body);raw.write_json(out/'VENDOR_RELEASE_REVIEW.json',dict(signature=sig,index_sha256=h,index_size=n));store=events/(out.name+'_VENDOR_SEGMENTS');store.mkdir(mode=0o700)
    idx=fetch(DIST+INDEX,n,True,out,'VENDOR_INDEX_FETCH');ir=ci.store_index(store,'vendor_Packages',idx);raw.write_json(out/'VENDOR_INDEX_SEGMENTS.json',ir);row=select_package(idx,h,n);raw.write_json(out/'VENDOR_SIGNED_PACKAGE.json',row);b=fetch(row['filename'],row['size'],True,out,'VENDOR_DEB_FETCH');dr=ci.store_index(store,'vendor_deb_Packages',b);raw.write_json(out/'VENDOR_DEB_SEGMENTS.json',dr);need(ci.restore_index(store,ir)==idx and ci.restore_index(store,dr)==b,'VENDOR_ROUNDTRIP');v=g.content_review(b,row,guest['files'],zstd);match=a.exact_matches(v,'containerd.io');result=dict(classification='VENDOR_SIGNED_BYTES_REVIEW_NOT_FRESHNESS',signature=sig,package=row,index_receipt=ir,deb_receipt=dr,content=v,provenance=match,installation_authorized=False);raw.write_json(out/'VENDOR_REVIEW.json',result);return match

GUEST=r'''
def policy_read(path,limit):
 import contextlib
 try:
  with contextlib.ExitStack() as st:
   fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);st.callback(os.close,fd)
   names=path.strip('/').split('/')
   for name in names[:-1]:
    fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd);st.callback(os.close,fd)
   leaf=os.open(names[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
   with os.fdopen(leaf,'rb') as h:
    s=os.fstat(h.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==0,'POLICY_METADATA');b=h.read(limit+1);need(len(b)<=limit,'POLICY_LIMIT')
   return dict(state='READ',text=b.decode('utf-8','strict'),sha256=sha(b))
 except OSError as ex:return dict(state='UNREADABLE',errno=ex.errno)
def policy_mount():
 # /proc/self is a kernel symlink, use this fixed procfs path only for mountinfo.
 with open('/proc/self/mountinfo','rb') as h:b=h.read(262145)
 need(len(b)<=262144,'MOUNTINFO_LIMIT');lines=b.decode('utf-8','strict').splitlines();return [l for l in lines if l.split(' - ',1)[0].split()[4]=='/sys/kernel/security']
def policy_observe(nonce,expected):
 try:
  need(re.fullmatch('[a-f0-9]{64}',nonce) and identity()==expected and os.geteuid()==expected['uid']>0,'GUEST_BASELINE_CHANGED');status=status_read();need(sha(status)==expected['dpkg_status'],'STATUS_PIN');paths=('/etc/apparmor.d/podman','/etc/apparmor.d/crun','/usr/bin/runc');files={p:dict(file=prov_file(p),ownership=prov_query(p)) for p in paths};mount=policy_mount();profiles=policy_read('/sys/kernel/security/apparmor/profiles',65536)
  need(identity()==expected and status_read()==status and files=={p:dict(file=prov_file(p),ownership=prov_query(p)) for p in paths} and mount==policy_mount() and profiles==policy_read('/sys/kernel/security/apparmor/profiles',65536),'GUEST_CHANGED');r=dict(schema='DAY04_GATE11_LOADED_POLICY_GUEST_V1',nonce=nonce,before=expected,after=expected,files=files,mount=mount,profiles=profiles,installation_authorized=False,policy_changed=False,runc_executed=False);sys.stdout.buffer.write(json.dumps(r,sort_keys=True).encode()+b'\n');return 0
 except (Exception,KeyboardInterrupt) as ex:print(type(ex).__name__+': '+str(ex),file=sys.stderr);return 4
'''

def payload(worker,expected):
    b=worker+ib.GUEST.encode()+gp.GUEST.encode()+GUEST.encode()+b'\nif __name__=="__main__":sys.exit(policy_observe(sys.argv[1],json.loads('+repr(json.dumps(expected)).encode()+b')))\n';need(len(b)<32768,'PAYLOAD_LIMIT');compile(b,'guest','exec');return b

def policy_review(stream,nonce,guest):
    v=e.strict(stream);f.exact(v,'schema nonce before after files mount profiles installation_authorized policy_changed runc_executed');expected=guest['before'];need(v['schema']=='DAY04_GATE11_LOADED_POLICY_GUEST_V1' and f.hex64(nonce) and v['nonce']==nonce and v['before']==v['after']==expected and expected['uid']==1000 and expected['dpkg_status']==gp.STATUS_PIN and expected['apparmor']=='Y' and expected['restriction']=='1' and all(v[n] is False for n in ('installation_authorized','policy_changed','runc_executed')),'POLICY_BINDING');need(set(v['files'])==set(POLICY_PATHS),'POLICY_PATHS');matches={}
    for path in POLICY_PATHS:
        row=v['files'][path];old=guest['files'][path];f.exact(row,'file ownership');file=row['file'];want=old['file'];need(file['state']=='REGULAR_ROOT_OWNED' and all(file[k]==want[k] for k in ('sha256','size','uid','gid','mode')) and gp.ownership(row['ownership'],path)==gp.ownership(old['ownership'],path),'POLICY_FILE_DRIFT');matches[path]=file['sha256']
    mount=v['mount'];need(isinstance(mount,list) and len(mount)<=16 and all(isinstance(x,str) and len(x)<=4096 for x in mount),'MOUNT_FORMAT');securityfs=len(mount)==1 and mount[0].split(' - ',1)[0].split()[4]=='/sys/kernel/security' and mount[0].split(' - ',1)[-1].split()[0]=='securityfs';p=v['profiles'];names={}
    if p['state']=='READ':
        f.exact(p,'state text sha256');b=p['text'].encode();need(len(b)<=65536 and e.sha(b)==p['sha256'],'PROFILE_STREAM');
        for line in p['text'].splitlines():
            m=re.fullmatch(r'(podman|crun) \((enforce|complain|unconfined|kill|default_allow|prompt)\)',line)
            if m:need(m[1] not in names,'PROFILE_DUPLICATE');names[m[1]]=m[2]
    else:f.exact(p,'state errno');need(p['state']=='UNREADABLE' and type(p['errno']) is int,'PROFILE_STATE')
    return dict(classification='GUEST_REPORTED_LOADED_NAMES_ONLY_NOT_CONFINEMENT',securityfs_observed=securityfs,profiles_state=p['state'],loaded_names=names if securityfs else {},loaded_count=len(names) if securityfs else 0,current_file_matches=matches,profile_source_flags='unconfined',loaded_policy_attested=False,kernel_confinement_verified=False,installation_authorized=False,freshness='NOT_ESTABLISHED')

def loaded(guest,worker,out,consent):
    for token in TOKENS:consent(token)
    nonce=secrets.token_hex(32);b=payload(worker,guest['before']);argv=ib.command(nonce);raw.write_json(out/'LOADED_POLICY_REQUEST.json',dict(nonce=nonce,expected=guest['before'],argv=argv,payload_sha256=e.sha(b),payload_size=len(b)));p=out/'LOADED_POLICY_SSH.stdout';r=raw.capture(argv,b,p,262144,timeout=150);raw.write_json(out/'LOADED_POLICY_SSH_RECEIPT.json',dict(r,nonce=nonce,payload_sha256=e.sha(b)));need(r['reason']=='EXIT' and r['exitcode']==0 and r['stderr']=='','LOADED_POLICY_SSH_FAILED');data=p.read_bytes();need(len(data)==r['stdout_size'] and e.sha(data)==r['stdout_sha256'],'LOADED_POLICY_STREAM');v=policy_review(data,nonce,guest);raw.write_json(out/'LOADED_POLICY_REVIEW.json',v);return v

class ReviewState:
    def __init__(self,req,retained):self.req=req;self.reviews={'apparmor':retained};self.tokens=[];self.fresh='NOT_ESTABLISHED';self.error=None;self.policy=None
    def consent(self,fn,token,timeout=None):
        fn(token,timeout);self.tokens.append(token)
    def disposition(self):
        v=a.disposition(self.req,self.reviews,self.fresh,'LAB_GATE11_INSTALLATION_ADMISSION_REVIEW_ONLY' in self.tokens);v['consents_completed']=list(self.tokens);v['loaded_policy_observation']=self.policy;v['review_error']=self.error;return v
