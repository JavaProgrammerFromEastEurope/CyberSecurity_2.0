"""Gate 11 evidence-bound admission REVIEW. No installation or hardware claims."""
import json, tempfile, time, sys, re, base64, select
from pathlib import Path
import gate11_retained as r
import gate11_acquisition as g
import gate11_isolated_apt as iso
import evidence_intake as e
import freshness as f
import external_trust as ext
import raw_evidence as raw
import current_index as ci
import retained_dpkg as deb
import provisioning as prov
need=e.need
RUN='DAY04_GATE11_RETAINED_APT_jy6mnhg1'; PIN='4ad372e0bf4fcbff7261540aa1a3b4a73edd1166f07885696acad6dc3e576308'; AUDIT='5a753076d45207b8e6071202f043f8556605df2cc3ee9b1778f669858960cdb9'; PREV='f82dd8007a820223e5bbd0d26fda0f8fd03deee1517c1ccce36d11e2f13d1b40'
TARGETS={'apparmor':{'/etc/apparmor.d/podman','/etc/apparmor.d/crun'},'containerd.io':{'/usr/bin/runc'}}
def intake(event,audit,guest,worker,index):
    need(len(event)==114729 and e.sha(event)==PIN and e.sha(audit)==AUDIT,'SUCCESS_INPUT_PIN');a=e.strict(audit);z=e.archive(event);p='PREFLIGHT_EVIDENCE/'+RUN+'/';need(e.manifest(z,p+'SHA256SUMS.txt')==61,'SUCCESS_MANIFEST');get=lambda n:e.strict(z[p+n]);report=get('report.json');m=get('SEQUENTIAL_MATRIX.json');pkg=get('GATE11_RETAINED_PACKAGE_REVIEW.json');apt=get('APT_SIMULATION_REVIEW.json');req=get('APT_SIMULATION_REQUEST.json');ssh=get('APT_SIMULATION_SSH_RECEIPT.json');stream=z[p+'APT_SIMULATION_SSH.stdout'];v=e.strict(stream)
    need(report['archives']['SHA256_CHECKSUM']['sha256']==PREV and report['exitcode']==m['exitcode']==4 and report['gate_reconcile_exit']==0 and report['sequence']==m['checks'] and not m['sequence_complete'] and [x['passed'] for x in m['checks']]==[1,1,20,248,810,270,65,3,6,20]+[0]*8,'SUCCESS_MATRIX')
    need(report['gate11_retained_review']==get('GATE11_RETAINED_RESULT.json')==dict(pkg,apt=apt) and pkg['freshness']=='NOT_ESTABLISHED' and pkg['installation_authorized'] is False,'SUCCESS_REPORT')
    need(index==z[p+'RETAINED_PROJECTION.Packages']==z[p+'APT_SIMULATION_PROJECTION.Packages'] and e.sha(index)==req['projection_sha256']==pkg['projection_sha256'],'SUCCESS_PROJECTION')
    need(ssh==dict(exitcode=0,reason='EXIT',stderr='',stdout_size=len(stream),stdout_sha256=e.sha(stream)) and a['ssh_receipt']==ssh and a['guest']==v and a['request']==req,'SUCCESS_STREAM')
    need(req['expected']==guest['before']==guest['after']==v['before']==v['after'] and v['uid']==1000 and v['before']['apparmor']=='Y' and v['before']['restriction']=='1','SUCCESS_BASELINE')
    need(iso.verify_result(v,pkg['plan'],index,req['expected'],req['nonce'])==apt==a['apt_review'] and apt['inst']==apt['conf']==12 and apt['removals']==apt['upgrades']==0,'SUCCESS_APT')
    # Reconstruct the exact inherited guest payload, without any transport call.
    import zlib, installed_baseline as ib
    items=iso.items_for(pkg['plan']);encoded=base64.b64encode(zlib.compress(index,9)).decode();pin=e.sha(index);expected=req['expected']
    payload=worker+ib.GUEST.encode()+iso.GUEST.encode()+b'\nif __name__=="__main__":sys.exit(isolated_guest(sys.argv[1],json.loads('+repr(json.dumps(expected)).encode()+b'),'+repr(encoded).encode()+b','+repr(pin).encode()+b',json.loads('+repr(json.dumps(items)).encode()+b')))\n'
    need(req['items']==items and req['payload_sha256']==e.sha(payload)==a['payload']['sha256'] and len(payload)==a['payload']['size']==28478 and a['payload']['argv']==ib.command(req['nonce']),'SUCCESS_PAYLOAD')
    need(a['event_sha256']==PIN and a['manifest_checks']==61 and a['baseline_packages']==795 and a['relationships']==pkg['plan']['edges_count']==2712 and a['installation_authorized'] is False and a['freshness']=='NOT_ESTABLISHED','SUCCESS_AUDIT')
    need(len(pkg['signatures'])==3 and len(pkg['index_receipts'])==6 and pkg['segments']==7 and len(pkg['retained_debs'])==len(pkg['content_reviews'])==12 and all(x['control_identity_verified'] for x in pkg['content_reviews']),'SUCCESS_CHAIN')
    return pkg,dict(classification='PINNED_GUEST_SIMULATION_REVIEW_NOT_ADMISSION',event_sha256=PIN,manifest_checks=61,baseline_packages=795,uid=1000,apt=apt,installation_authorized=False)

def request(pkg,guest,chain):
    items=iso.items_for(pkg['plan']);need(len(items)==12 and pkg['plan']['edges_count']==2712 and not pkg['plan']['issues'],'PLAN_BINDING')
    return dict(schema='DAY04_GATE11_INSTALLATION_ADMISSION_REQUEST_V1',simulation_sha256=PIN,baseline=guest['before'],plan_sha256=f.hashobj(pkg['plan']),projection_sha256=pkg['projection_sha256'],release_set_sha256=f.hashobj(chain['releases']),releases=chain['releases'],packages=pkg['retained_debs'],items=items,runtime='crun',containerd_io_retained=True,provenance_targets={n:sorted(v) for n,v in TARGETS.items()},required_proofs=list(ext.REQUIRED_PROOFS),trusted_time_schema='DAY04_TRUSTED_TIME_V1',witness_schema='DAY04_CURRENT_REPOSITORY_WITNESS_V1',policy_schema='DAY04_EXTERNAL_TRUST_POLICY_V1',commissioning_schema='DAY04_COMMISSIONING_REVIEW_POLICY_V1',manual_review_token='LAB_GATE11_INSTALLATION_ADMISSION_REVIEW_ONLY',freshness='NOT_ESTABLISHED',installation_authorized=False,gate11=0,production='BLOCKED/NO-GO')

def exact_matches(content,name):
    need(content['package']==name and content['control_identity_verified'] is True and set(content['file_matches'])==TARGETS[name] and all(x['matches'] is True and x['sha256']==x['observed_sha256'] for x in content['file_matches'].values()),'PROVENANCE_CONTENT_MISMATCH')
    return dict(classification='SIGNED_PACKAGE_BYTES_MATCH_ARCHIVED_GUEST_OBSERVATION',package=name,file_matches=content['file_matches'],loaded_profile_verified=False,current_guest_revalidated=False,installation_authorized=False)

def apparmor_row(archive,audit,binary):
    files,_,segments=r.input_archive(archive,audit);key=files[r.PRE+'current-repository-keyring.gpg'];need(e.sha(key)==r.k.OLD,'KEYRING_PIN');idx=[]
    with tempfile.TemporaryDirectory(prefix='day04_admission_indices_') as td:
        d=Path(td)
        for n,b in segments.items():raw.put(d/n,b)
        for s in f.SUITES:
            body,_=f.gpg_verify(files[r.PRE+s+'.InRelease'],key,r.k.FPR,binary);hashes,_=deb.release_hashes(body,s)
            for c in f.sr.COMPS:
                suffix,row,plain=ci.choose(hashes,c+'/binary-arm64/Packages');rr=e.strict(files[r.PRE+'INDEX_'+s+'_'+c+'_ACQUISITION.json']);need(rr['signed_transport']==row and rr['signed_plain']==plain,'INDEX_BINDING');b=ci.restore_index(d,rr['receipt']);idx.append((s+'_'+c,ci.unpack(b,suffix,row,plain)))
        selected=g.select(idx);p=selected.get('apparmor');need(p is not None and p['version']==g.APPARMOR and p['architecture']=='arm64','APPARMOR_EXACT_VERSION');return p

def disposition(req,provenance,freshness,manual=False):
    # A signed claim, local journal, or operator review cannot prove independent custody.
    blockers=['INDEPENDENT_PROTECTED_CHECKPOINT_NOT_COMMISSIONED','FRESH_GUEST_BASELINE_AND_LOADED_POLICY_NOT_ATTESTED','INSTALLATION_EXECUTOR_NOT_ADMITTED','OCI_IMAGE_AND_RUNTIME_ADMISSION_NOT_ESTABLISHED']
    need(freshness in ('NOT_ESTABLISHED','CANDIDATE_EXTERNAL_WITNESS_CLAIM_NOT_COMMISSIONED'),'FRESHNESS_CLAIM_SCOPE');blockers.append('INDEPENDENT_FRESHNESS_NOT_ESTABLISHED')
    for n in TARGETS:
        if n not in provenance:blockers.append(n.upper()+'_SIGNED_CONTENT_NOT_VERIFIED')
    if not manual:blockers.append('MANUAL_REVIEW_NOT_GIVEN')
    return dict(classification='FAIL_CLOSED_INSTALLATION_ADMISSION_REVIEW_ONLY',request_sha256=f.hashobj(req),blockers=blockers,provenance=provenance,freshness=freshness,manual_review=manual,installation_authorized=False,mutation_dispatched=False,hardware_rollback_pass=0,gate11=0,production='BLOCKED/NO-GO')

def run(archive,audit,pkg,guest,chain,expected,historical,binary,out,events,consent,*,trust=None,vendor=None,apparmor=None,apparmor_download=False,zstd=None):
    need(sys.platform=='darwin','MAC_ONLY');consent('LAB_GATE11_INSTALLATION_ADMISSION_REVIEW_ONLY');req=request(pkg,guest,chain);reviews={};fresh='NOT_ESTABLISHED'
    # Reverify original signed releases before live external review; exact archived set only.
    files,_,_=r.input_archive(archive,audit);key=files[r.PRE+'current-repository-keyring.gpg'];need(e.sha(key)==r.k.OLD,'KEYRING_PIN')
    for suite in f.SUITES:
        signed=files[r.PRE+suite+'.InRelease'];body,sig=f.gpg_verify(signed,key,r.k.FPR,binary);_,dates=deb.release_hashes(body,suite);need(chain['releases'][suite]==dict(sha256=e.sha(signed),**dates),'RELEASE_BINDING')
    # No installation path, even if all signed reviews pass.
    need(not (apparmor and apparmor_download),'APPARMOR_INPUT_EXCLUSIVE')
    if apparmor or apparmor_download:
        consent('LAB_GATE11_APPARMOR_SIGNED_DEB_REVIEW');p=apparmor_row(archive,audit,binary);
        if apparmor_download:
            consent('LAB_GATE11_APPARMOR_DOWNLOAD_ONLY');b=g.fetch_deb(p)
        else:b=prov.safe_read(apparmor,p['size'])
        v=exact_matches(g.content_review(b,p,guest['files'],zstd),'apparmor');raw.write_json(out/'APPARMOR_SIGNED_CONTENT_REVIEW.json',dict(v,signed_package=p,deb_sha256=e.sha(b)));store=events/(out.name+'_APPARMOR_SEGMENTS');store.mkdir(mode=0o700);receipt=ci.store_index(store,'apparmor_deb_Packages',b);need(ci.restore_index(store,receipt)==b,'APPARMOR_SEGMENT');raw.write_json(out/'APPARMOR_DEB_SEGMENTS.json',receipt);reviews['apparmor']=v
    if vendor:
        consent('LAB_GATE11_VENDOR_BUNDLE_REVIEW');store=events/(out.name+'_VENDOR_SEGMENTS');store.mkdir(mode=0o700);v=g.vendor_review(*vendor,binary,guest,zstd,store,out);raw.write_json(out/'VENDOR_REVIEW.json',v);reviews['containerd.io']=exact_matches(v['content'],'containerd.io')
    if trust:
        v=g.trust_review(*trust,binary,out,chain,expected,historical,consent);need(v['installation_authorized'] is False and v['external_state_independently_commissioned'] is False,'CLAIM_SCOPE');fresh=v['freshness']
    return disposition(req,reviews,fresh,True)
