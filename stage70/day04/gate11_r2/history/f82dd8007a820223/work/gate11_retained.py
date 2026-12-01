"""Offline reconciliation of exact acquired signed indexes. No trust admission or install."""
import tempfile,sys,json,base64,os,hashlib
from pathlib import Path
import evidence_intake as e,gate11_acquisition as g,gate11_keyring as k,gate11_isolated_apt as iso,current_index as ci,raw_evidence as raw,external_trust as ext,freshness as f,retained_dpkg as deb,provisioning as prov
need=e.need
APIN='4292dec4e9eb4d00f07537c933b63921f3d33fb5670fb88e80597b6624b9b26a'; SIZE=13228253
AUDIT='25f3a1afb1fbbc85c00c6cb4a034953b8709f5337dba993f363edc171287c742'
RUN='DAY04_GATE11_KEYRING_RECOVERY_btauxq9a'; ISO='DAY04_GATE11_ISOLATED_APT_0ofn8ttu'; PRE='PREFLIGHT_EVIDENCE/'+RUN+'/'
SPECS={
'DAY04_GATE11_PROVENANCE_0a8zluif':('f274da88b7f70c76c9e3fcfe7cfedd0c1234a4b1295fc3063fcf13110bd09a3a',62794,50),
'DAY04_GATE11_ACQUISITION_9g4bpt0i':('9cc51e9d2fdb73acb2bbf36dc7c71cd66a500c950ff4234bf4d651744867d1f3',63219,46),
RUN:('62c7fbb8d33264004ea76e560c866fcc2575f47014cbf22af3e54725f0721891',201591,61),
ISO:('2ba6179650e74f4e10ac512c8a60497a42ebdf538960d936a65a54b253771568',65090,48)}
SEG='Events/'+RUN+'_CURRENT_PACKAGE_SEGMENTS/'

def input_archive(b,a):
    need(len(b)==SIZE and e.sha(b)==APIN and e.sha(a)==AUDIT,'RETAINED_INPUT_PIN');files=e.archive(b);audit=e.strict(a);union=set();reports={}
    need(audit['archive_sha256']==APIN and audit['archive_bytes']==SIZE and audit['files']==len(files) and audit['retained_deb_matches']==12 and audit['segments']==7 and audit['installation_authorized'] is False and audit['freshness']=='NOT_ESTABLISHED','AUDIT_BINDING')
    for name,(pin,size,count) in SPECS.items():
        n='Events/'+name+'.zip';v=files[n];need(len(v)==size and e.sha(v)==pin,'EVENT_PIN');z=e.archive(v);p='PREFLIGHT_EVIDENCE/'+name+'/';need(e.manifest(z,p+'SHA256SUMS.txt')==count and all(files[x]==y for x,y in z.items()),'EVENT_MIRROR');r=e.strict(z[p+'report.json']);m=e.strict(z[p+'SEQUENTIAL_MATRIX.json']);need(r['exitcode']==m['exitcode']==4 and r['sequence']==m['checks'] and not m['sequence_complete'] and r['gate_reconcile_exit']==0 and r['production']=='BLOCKED/NO-GO' and [x['passed'] for x in m['checks']]==[1,1,20,248,810,270,65,3,6,20]+[0]*8,'EVENT_MATRIX');reports[name]=r;union.update(z);union.add(n)
        q=audit['runs'][name];need((q['sha256'],q['bytes'],q['manifest_checks'],q['mirrors'],q['exitcode'])==(pin,size,count,len(z),4) and q['error']==r.get('error'),'EVENT_AUDIT_BINDING')
    need('HTTP Error 403: Forbidden' in reports[RUN]['error'] and 'DEB_HTTPS_WORKER' in reports[RUN]['error'] and 'socket.timeout: The read operation timed out' in reports[ISO]['error'] and 'HTTPS_WORKER_FAILED' in reports[ISO]['error'],'RETAINED_FAILURES')
    seg={n[len(SEG):]:v for n,v in files.items() if n.startswith(SEG)};need(set(files)==union|{SEG+n for n in seg} and all('/' not in n for n in seg),'ARCHIVE_COVERAGE')
    return files,audit,seg

def assemble(parts):
    need(len(parts)==2 and all(isinstance(b,bytes) for b in parts),'SEGMENT_COUNT');b=b''.join(parts);need(len(b)==SIZE and e.sha(b)==APIN,'RETAINED_ASSEMBLY_PIN');return b

def match_package(p,h,b):
    need(all(h[x]==p[x] for x in ('package','version','architecture','size','sha512')) and e.sha(b)==h['sha256'],'RETAINED_PACKAGE_BINDING');return g.verify_deb(b,p)

def review(archive,audit_raw,original_path,expected,historical_guest,status,provenance_guest,binary,zstd):
    files,audit,seg=input_archive(archive,audit_raw);get=lambda n:e.strict(files[PRE+n]);current=get('CURRENT_REPOSITORY.json');old=files[PRE+'current-repository-keyring.gpg'];new=files[PRE+'downloaded-repository-keyring.gpg'];need(k.compare(old,new)==get('KEYRING_REPRESENTATION_REVIEW.json')==current['representation_review'],'KEYRING_REPRESENTATION')
    need(expected['keyring_sha256']==k.OLD and e.sha(old)==k.OLD and historical_guest['before']==historical_guest['after']==provenance_guest['before']==provenance_guest['after'],'BASELINE_BINDING')
    indices=[];receipts=[];signatures=[];used=set();compressed=plain_total=0
    with tempfile.TemporaryDirectory(prefix='day04_retained_current_') as td:
        d=Path(td);store=d/'segments';store.mkdir()
        for n,b in seg.items():raw.put(store/n,b)
        for s in f.SUITES:
            signed=files[PRE+s+'.InRelease'];body,sig=f.gpg_verify(signed,old,k.FPR,binary);hashes,dates=deb.release_hashes(body,s);need(current['releases'][s]==dict(sha256=e.sha(signed),**dates),'RELEASE_BINDING');signatures.append({'suite':s,**sig})
            for c in f.sr.COMPS:
                rel=c+'/binary-arm64/Packages';suffix,row,plain=ci.choose(hashes,rel);r=get('INDEX_'+s+'_'+c+'_ACQUISITION.json');rec=r['receipt'];need(r=={'suite':s,'component':c,'url':ci.url_for(s,c,suffix),'signed_transport':row,'signed_plain':plain,'receipt':rec} and rec['name']==s+'_'+c+'_Packages'+suffix,'INDEX_BINDING');n=rec['name']+'.receipt.json';need(e.strict(seg[n])==rec,'SEGMENT_RECEIPT');used.add(n);used.update(p['name'] for p in rec['parts']);b=ci.restore_index(store,rec);data=ci.unpack(b,suffix,row,plain);compressed+=len(b);plain_total+=len(data);indices.append((s+'_'+c,data));receipts.append(r)
        need(used==set(seg) and len(used)-6==7 and receipts==audit['index_receipts'] and compressed==audit['compressed_bytes'] and plain_total==audit['plain_bytes'],'INDEX_AUDIT_BINDING')
        selected=g.select(indices);p=g.plan(selected,status);need(p==get('GATE11_CURRENT_PLAN.json')==audit['plan'] and p['relationship_satisfied'] and p['edges_count']==2712 and len(p['packages'])==12,'CURRENT_PLAN_BINDING');index=iso.projection(indices,selected);del indices
        original=e.archive(ext.check_pin(prov.safe_read(original_path,ext.SIZE),ext.PIN,ext.SIZE));idx=e.strict(ext.check_pin(original[ext.SEG+'RAW_INDEX.json'],ext.INDEX));oldseg=d/'oldseg';oldseg.mkdir()
        for n in ['RAW_INDEX.json']+[x['name'] for x in idx['parts']]:raw.put(oldseg/n,original[ext.SEG+n])
        del original
        dest=d/'retained';raw.restore(oldseg,ext.INDEX,raw.pins(expected),dest,historical_guest['before']);need(f.read_file(dest,'keyring.gpg',2*1024**2)==old,'RETAINED_KEYRING')
        reviews=[];matched=[]
        for pkg in p['packages']:
            h=next(x for x in historical_guest['packages'] if x['package']==pkg['package']);b=f.read_file(dest,h['file'],h['size']);pin=match_package(pkg,h,b);matched.append({'package':pkg['package'],'version':pkg['version'],'architecture':pkg['architecture'],'signed_size':pkg['size'],'signed_sha512':pkg['sha512'],'retained_match':True,'sha256':pin});reviews.append(dict(g.content_review(b,pkg,provenance_guest['files'],zstd),sha256=pin))
        need(matched==audit['retained_deb_review'] and len(reviews)==12,'DEB_AUDIT_BINDING')
    result={'classification':'RETAINED_SIGNED_BYTES_RECONCILED_NOT_FRESHNESS_OR_ADMISSION','archive_sha256':APIN,'audit_sha256':AUDIT,'manifest_checks':205,'segments':7,'signatures':signatures,'index_receipts':receipts,'plan':p,'retained_debs':matched,'content_reviews':reviews,'projection_sha256':e.sha(index),'network_downloads':0,'apparmor_exact_version_available':'apparmor' in selected,'apparmor_content_verified':False,'containerd_content_verified':False,'freshness':'NOT_ESTABLISHED','installation_authorized':False,'gate11':0,'production':'BLOCKED/NO-GO'}
    return result,index

def run(archive,audit,original_path,expected,historical_guest,status,provenance_guest,binary,worker,out,consent,zstd=None):
    need(sys.platform=='darwin','MAC_ONLY');consent('LAB_GATE11_RETAINED_OFFLINE_REVIEW');result,index=review(archive,audit,original_path,expected,historical_guest,status,provenance_guest,binary,zstd);raw.write_json(out/'GATE11_RETAINED_PACKAGE_REVIEW.json',result);raw.put(out/'RETAINED_PROJECTION.Packages',index);result['apt']=iso.simulate_guest(provenance_guest,worker,result['plan'],index,out,consent);raw.write_json(out/'APT_SIMULATION_REVIEW.json',result['apt']);return result
