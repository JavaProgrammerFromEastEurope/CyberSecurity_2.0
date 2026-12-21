"""Gate 11 simulation using a private projection of verified signed Packages.
No apt update, install, trusted=yes, or system configuration changes.
"""
import base64, hashlib, json, re, secrets, sys, tempfile, zlib
from pathlib import Path
import gate11_keyring as k
import gate11_acquisition as g
import evidence_intake as e
import raw_evidence as raw
import installed_baseline as ib
need=e.need

# Preserve exact selected stanzas rather than reconstructing dependencies from a subset.
def projection(indices, selected):
    wanted={n:p for n,p in selected.items() if n in g.NAMES}
    need(set(wanted)==g.NAMES,'PROJECTION_COVERAGE')
    found={}
    for source,data in indices:
        for stanza in data.split(b'\n\n'):
            if not stanza.strip():continue
            # Fast filter before parsing; full parser and row equality remain mandatory.
            m=re.search(rb'(?m)^Package: ([a-z0-9+.-]+)$',stanza)
            if not m or m[1].decode() not in wanted:continue
            name=m[1].decode();p=wanted[name];rows=list(g.clo.control_records(stanza+b'\n'))
            need(len(rows)==1,'PROJECTION_STANZA');x=rows[0]
            if (x.get('Version'),x.get('Architecture'))!=(p['version'],p['architecture']):continue
            q=g.row(x,source)
            need(source in p['sources'] and {a:b for a,b in q.items() if a!='sources'}=={a:b for a,b in p.items() if a!='sources'},'PROJECTION_BINDING')
            need(len(stanza)<=16384 and not re.search(rb'[\x00-\x08\x0b-\x1f\x7f]',stanza),'PROJECTION_CONTROL')
            stanza=stanza.rstrip(b'\n')+b'\n\n'
            need(name not in found or found[name]==stanza,'PROJECTION_EQUIVOCATION');found[name]=stanza
    need(set(found)==g.NAMES,'PROJECTION_COVERAGE');data=b''.join(found[n] for n in sorted(found));need(len(data)<=196608,'PROJECTION_SIZE');return data

# Executed on the guest only as unprivileged user, also independently tested locally.
GUEST=r'''
def isolated_apt_simulation(status, index, items):
 import tempfile,subprocess,os,hashlib,re,resource
 from pathlib import Path
 def h(b):return hashlib.sha256(b).hexdigest()
 if os.getuid()!=os.geteuid() or os.geteuid()==0:raise ValueError('NONROOT_REQUIRED')
 if len(status)>8*1024**2 or not 0<len(index)<=196608 or not 0<len(items)<=64 or not all(re.fullmatch(r'[a-z0-9+.-]+=[A-Za-z0-9.+:~_-]+',v) for v in items) or len(set(items))!=len(items):raise ValueError('ISOLATED_INPUT')
 with tempfile.TemporaryDirectory(prefix='day04_isolated_apt_',dir='/tmp') as td:
  d=Path(td);d.chmod(0o700)
  for n in ('lists','lists/partial','cache','cache/archives','cache/archives/partial','conf.d','sources.d','preferences.d','repo','log'):(d/n).mkdir(mode=0o700)
  for n,b in [('status',status),('empty.conf',b''),('preferences',b''),('sources.list',('deb file:'+str(d/'repo')+' ./\n').encode())]:(d/n).write_bytes(b)
  # APT list filename for a flat file repository. Not an authenticated APT source.
  cfg='\n'.join(['Dir::Etc "'+str(d)+'";','Dir::Etc::main "empty.conf";','Dir::Etc::parts "conf.d";','Dir::Etc::sourcelist "sources.list";','Dir::Etc::sourceparts "sources.d";','Dir::Etc::preferences "preferences";','Dir::Etc::preferencesparts "preferences.d";','Dir::State "'+str(d)+'";','Dir::State::status "'+str(d/'status')+'";','Dir::State::lists "'+str(d/'lists')+'";','Dir::Cache "'+str(d/'cache')+'";','Dir::Cache::archives "'+str(d/'cache/archives')+'";','Dir::Log "'+str(d/'log')+'";','Dir::Cache::pkgcache "";','Dir::Cache::srcpkgcache "";','APT::Architecture "arm64";','APT::Architectures { "arm64"; };','APT::Get::Simulate "true";','APT::Get::Download "false";','APT::Install-Recommends "false";','APT::Install-Suggests "false";','Debug::NoLocking "true";'])+'\n'
  (d/'simulation.conf').write_text(cfg)
  args=['/usr/bin/apt-get','-s','--no-download','--no-remove','--no-upgrade','--no-install-recommends','install',*items]
  env={'PATH':'/usr/bin:/bin','HOME':td,'LC_ALL':'C','APT_CONFIG':str(d/'simulation.conf')}
  target=subprocess.run(['/usr/bin/apt-get','indextargets','--no-release-info','--format','$(FILENAME)'],cwd=d,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
  names=[v for v in target.stdout.decode('utf-8').splitlines() if v.startswith(str(d/'lists')+'/') and v.endswith('_Packages')]
  if target.returncode!=0 or target.stderr or len(names)!=1:raise ValueError('PRIVATE_INDEX_TARGET')
  lists=Path(names[0]);
  if lists.parent!=d/'lists' or not lists.name.endswith('_Packages'):raise ValueError('PRIVATE_INDEX_PATH')
  with lists.open('xb') as hnd:hnd.write(index)
  def limits():resource.setrlimit(resource.RLIMIT_FSIZE,(262144,262144))
  with (d/'stdout').open('xb') as so,(d/'stderr').open('xb') as se:
   q=subprocess.run(args,cwd=d,env=env,stdin=subprocess.DEVNULL,stdout=so,stderr=se,timeout=60,preexec_fn=limits)
  stdout=(d/'stdout').read_bytes();stderr=(d/'stderr').read_bytes()
  if len(stdout)+len(stderr)>262144 or (d/'status').read_bytes()!=status or lists.read_bytes()!=index:raise ValueError('ISOLATED_STATE_CHANGED')
  return dict(argv=args,exitcode=q.returncode,stdout=stdout.decode('utf-8'),stderr=stderr.decode('utf-8'),uid=os.geteuid(),index_sha256=h(index),status_sha256=h(status),config=cfg,private_root=td,network_sources=0,simulation_only=True,installation_authorized=False)

def isolated_guest(nonce,expected,index_encoded,index_pin,items):
 try:
  import base64,zlib
  need(re.fullmatch('[a-f0-9]{64}',nonce) is not None and identity()==expected and os.geteuid()==expected['uid']>0,'GUEST_BASELINE_CHANGED')
  before=status_read();need(sha(before)==expected['dpkg_status'],'STATUS_PIN')
  d=zlib.decompressobj();index=d.decompress(base64.b64decode(index_encoded,validate=True),196609);need(d.eof and not d.unused_data and not d.unconsumed_tail and len(index)<=196608 and sha(index)==index_pin,'PROJECTION_PIN')
  result=isolated_apt_simulation(before,index,items);need(identity()==expected and status_read()==before,'GUEST_CHANGED');result.update(nonce=nonce,before=expected,after=expected);print(json.dumps(result,sort_keys=True));return 0
 except Exception as ex:print(json.dumps({'nonce':nonce,'error':str(ex)}));return 4
'''

def items_for(p):
    need(p['relationship_satisfied'] and p['install_authorized'] is False and p['runtime']=='crun' and p['containerd_io_retained'] is True,'DEPENDENCY_BLOCKED')
    need({x['package'] for x in p['packages']}==g.NAMES and len(p['packages'])==len(g.NAMES),'PLAN_COVERAGE')
    return [x['package']+'='+x['version'] for x in p['packages']]

def verify_result(v,p,index,expected,nonce):
    items=items_for(p);need(v['nonce']==nonce and v['before']==v['after']==expected and v['uid']==expected['uid']>0 and v['status_sha256']==expected['dpkg_status'] and v['index_sha256']==e.sha(index),'ISOLATED_GUEST_BINDING')
    need(v['argv']==['/usr/bin/apt-get','-s','--no-download','--no-remove','--no-upgrade','--no-install-recommends','install',*items] and v['exitcode']==0 and v['network_sources']==0 and v['simulation_only'] is True and v['installation_authorized'] is False,'ISOLATED_APT_RESULT')
    need(v['stderr']=='' and re.fullmatch(r'/tmp/day04_isolated_apt_[a-z0-9_]+',v['private_root']) is not None,'ISOLATED_APT_DIAGNOSTICS');
    result=g.apt_review(v['stdout'],p);result.update(classification='GUEST_PRIVATE_SIGNED_INDEX_PROJECTION_SIMULATION_NOT_ADMISSION',index_sha256=e.sha(index),network_sources=0,freshness='NOT_ESTABLISHED');return result

def simulate_guest(gst,worker,p,index,out,consent):
    items=items_for(p);expected=gst['before'];need(gst['after']==expected,'GUEST_BASELINE_CHANGED');nonce=secrets.token_hex(32);encoded=base64.b64encode(zlib.compress(index,9)).decode();pin=e.sha(index)
    payload=worker+ib.GUEST.encode()+GUEST.encode()+b'\nif __name__=="__main__":sys.exit(isolated_guest(sys.argv[1],json.loads('+repr(json.dumps(expected)).encode()+b'),'+repr(encoded).encode()+b','+repr(pin).encode()+b',json.loads('+repr(json.dumps(items)).encode()+b')))\n'
    need(len(payload)<32768,'PAYLOAD_LIMIT');raw.put(out/'APT_SIMULATION_PROJECTION.Packages',index);raw.write_json(out/'APT_SIMULATION_REQUEST.json',{'nonce':nonce,'expected':expected,'items':items,'projection_sha256':pin,'payload_sha256':e.sha(payload),'mode':'PRIVATE_SIGNED_INDEX_PROJECTION_SIMULATION_ONLY','installation_authorized':False})
    for token in g.gp.TOKENS:consent(token)
    consent('LAB_GATE11_APT_SIMULATION_ONLY');consent('LAB_GATE11_ISOLATED_APT_PROJECTION_ONLY');path=out/'APT_SIMULATION_SSH.stdout';rec=raw.capture(ib.command(nonce),payload,path,524288,timeout=100);raw.write_json(out/'APT_SIMULATION_SSH_RECEIPT.json',rec);need(rec['reason']=='EXIT' and rec['exitcode']==0 and rec['stderr']=='','APT_SSH');b=path.read_bytes();need(len(b)==rec['stdout_size'] and e.sha(b)==rec['stdout_sha256'],'APT_STREAM');return verify_result(e.strict(b),p,index,expected,nonce)

from gate11_keyring import clo,gp,ci,select,plan,fetch_deb,verify_deb,content_review,NAMES,vendor_review,trust_review,tarfile,subprocess,Path,ext,f
def run(guest,status,worker,expected,historical,binary,out,events,consent,*,retained,vendor=None,trust=None,zstd=None):
    need(sys.platform=='darwin','MAC_ONLY');binary=Path(binary).resolve(strict=True);need(clo.baseline(status,gp.STATUS_PIN) and guest['before']==guest['after'],'BASELINE');consent('LAB_GATE11_CURRENT_DOWNLOAD_ONLY');p={'gpgv_sha256':e.sha(binary.read_bytes()),'repository_keyring_sha256':expected['keyring_sha256']};raw.write_json(out/'ACQUISITION_KEY_PINS.json',dict(p,classification='RETAINED_KEYRING_NOT_INDEPENDENT_PROVENANCE'));current=k.current_bytes(out,p,binary,historical,retained);raw.write_json(out/'CURRENT_REPOSITORY.json',current);events.mkdir(parents=True,exist_ok=True);need(not any(q.is_symlink() for q in (events,*events.parents)),'EVENTS_SYMLINK');store=events/(out.name+'_CURRENT_PACKAGE_SEGMENTS');store.mkdir(mode=0o700);print('CURRENT_PACKAGE_SEGMENTS='+str(store),flush=True)
    with tempfile.TemporaryDirectory(prefix='day04_gate11_indices_') as td:
        work=Path(td)
        for n in ['current-repository-keyring.gpg']+[s+'.InRelease' for s in f.SUITES]:raw.put(work/n,f.read_file(out,n,2*1024**2))
        receipts=ci.acquire_indices(work,store,out,p,binary,current,historical,None,expected,None);
        def indices():
            for s in f.SUITES:
                for c in f.sr.COMPS:yield s+'_'+c,f.read_file(work,s+'_'+c+'_Packages',ci.LIMIT)
        selected=select(indices());index_projection=projection(indices(),selected) if set(selected)>=NAMES else None
    plan_data=plan(selected,status);raw.write_json(out/'GATE11_CURRENT_PLAN.json',plan_data);debs=[];total=0
    if index_projection is not None:raw.write_json(out/'APT_PROJECTION_BINDING.json',{'projection_sha256':e.sha(index_projection),'plan_sha256':e.sha(json.dumps(plan_data,sort_keys=True).encode()),'signed_plain_indices':[r['signed_plain'] for r in receipts],'classification':'EXACT_SELECTED_STANZAS_NOT_REPOSITORY_AUTHORIZATION','installation_authorized':False})
    for n,pkg in sorted(selected.items()):
        total+=pkg['size'];need(total<=256*1024**2,'DEB_TOTAL_LIMIT');b=fetch_deb(pkg);h=verify_deb(b,pkg);rec=ci.store_index(store,'deb_%03d_Packages'%len(debs),b);need(ci.restore_index(store,rec)==b,'DEB_SEGMENT_ROUNDTRIP');raw.write_json(out/('DEB_'+n+'_BYTES.json'),{'package':pkg,'receipt':rec,'sha256':h});v={'package':n,'sha256':h,'bytes_verified':True,'segment_receipt':rec}
        try:v['content']=content_review(b,pkg,guest['files'],zstd)
        except (ValueError,OSError,tarfile.TarError,subprocess.SubprocessError) as ex:v['content_error']=str(ex)
        debs.append(v);raw.write_json(out/('DEB_'+n+'_REVIEW.json'),v)
    index={'indices':receipts,'debs':debs,'releases':current['releases'],'installation_authorized':False};raw.write_json(store/'INDEX_SET.json',index);raw.write_json(out/'CURRENT_PACKAGE_SET.json',dict(index,index_set_sha256=e.sha((store/'INDEX_SET.json').read_bytes())))
    result={'classification':'CURRENT_SIGNED_BYTES_CANDIDATE_NOT_ADMISSION','plan':plan_data,'downloaded_debs':len(debs),'apparmor_exact_version_available':'apparmor' in selected,'vendor':'NOT_PROVIDED','apt':'NOT_RUN','freshness':'NOT_ESTABLISHED','gate11':0,'installation_authorized':False,'production':'BLOCKED/NO-GO'}
    if vendor:
        consent('LAB_GATE11_VENDOR_BUNDLE_REVIEW');result['vendor']=vendor_review(*vendor,binary,guest,zstd,store,out);raw.write_json(out/'VENDOR_REVIEW.json',result['vendor'])
    if plan_data['relationship_satisfied'] and all('content' in v for v in debs if v['package'] in NAMES):
        result['apt']=simulate_guest(guest,worker,plan_data,index_projection,out,consent);raw.write_json(out/'APT_SIMULATION_REVIEW.json',result['apt'])
    if trust:result['external_trust']=trust_review(*trust,binary,out,current,expected,historical,consent)
    return result
