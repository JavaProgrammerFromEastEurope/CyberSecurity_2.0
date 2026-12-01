"""Read-only evidence reconciliation; never execute package contents."""
import sys, pathlib, json, hashlib, base64, re, subprocess
from audit_mac_admission_http403 import D,R,sha,need,strict,readzip,manifest
sys.path[:0]=[str(R/'work')]+[str(D/n/'work') for n in ('gate11_retained','gate11_isolated_apt','gate11_keyring','gate11_acquisition','gate11_freshness','gate11','cross_scope','current_index')]
import gate11_admission as a
RUN='DAY04_GATE11_ADMISSION_xlw3260h'; OLD='DAY04_GATE11_ADMISSION_5bxr28a1'; MIR='DAY04_APPARMOR_MIRROR_QxbySO'; P='PREFLIGHT_EVIDENCE/'+RUN+'/'; S='Events/'+RUN+'_APPARMOR_SEGMENTS/'
def main():
 b=(D/'Archive(20261201-193359).zip').read_bytes();o=readzip(b);events={};covered=set();counts={}
 for n in (RUN,OLD,MIR):
  path='Events/'+n+'.zip';eb=o[path];f=readzip(eb);p=n+'/' if n==MIR else 'PREFLIGHT_EVIDENCE/'+n+'/'
  if n==MIR:
   normalized={k:v for k,v in f.items()};lines=f[p+'SHA256SUMS.txt'].decode().splitlines();seen=set()
   for line in lines:
    h,name=line.split('  ',1);need(name.startswith('./'),'MIRROR_PATH');k=p+name[2:];need(k not in seen and sha(f[k])==h,'MIRROR_HASH');seen.add(k)
   need(set(f)==seen|{p+'SHA256SUMS.txt'},'MIRROR_COVERAGE');count=len(seen);prefix='Events/'
  else:count=manifest(f,p);prefix=''
  need(all(o[prefix+k]==v for k,v in f.items()),'MIRRORED_BYTES');covered.update(prefix+k for k in f);covered.add(path);events[n]=dict(size=len(eb),sha256=sha(eb),manifest_checks=count,mirrored_files=len(f));counts[n]=f
  (R/(n+'.zip')).write_bytes(eb) if n!=OLD else need((R/(n+'.zip')).read_bytes()==eb,'HISTORICAL_EVENT')
 f=counts[RUN];get=lambda k:strict(f[P+k]);r=get('report.json');m=get('SEQUENTIAL_MATRIX.json');disp=get('GATE11_INSTALLATION_DISPOSITION.json');s=get('CURRENT_STATUS.json');req=get('GATE11_INSTALLATION_ADMISSION_REQUEST.json');record=get('APPARMOR_SIGNED_INDEX_RECORD.json');v=get('APPARMOR_SIGNED_CONTENT_REVIEW.json');receipt=get('APPARMOR_DEB_SEGMENTS.json')
 need(r['exitcode']==r['underlying_exitcode']==m['exitcode']==4 and r['gate_reconcile_exit']==0 and 'error' not in r and r['sequence']==m['checks'] and not m['sequence_complete'] and [x['passed'] for x in m['checks']]==[1,1,20,248,810,270,65,3,6,20]+[0]*8,'MATRIX')
 need(s['freshness']=='NOT_ESTABLISHED' and s['installation_authorized'] is False and s['production']=='BLOCKED/NO-GO','STATUS')
 need(f[P+'APPARMOR_DEB_SEGMENTS.json']==o[S+'apparmor_deb_Packages.receipt.json'],'SEGMENT_RECEIPT');part=receipt['parts'][0];need(len(receipt['parts'])==1 and part['offset']==0,'SEGMENT_COUNT');pb=o[S+part['name']];need(sha(pb)==part['sha256'],'SEGMENT_PIN');z=readzip(pb);need(set(z)=={'index.bin'},'SEGMENT_MEMBER');deb=z['index.bin'];need(len(deb)==part['bytes']==receipt['bytes']==367038 and sha(deb)==receipt['sha256']==part['data_sha256'] and hashlib.sha512(deb).hexdigest()==receipt['sha512']==record['sha512'],'DEB_PIN');covered.update([S+part['name'],S+'apparmor_deb_Packages.receipt.json']);need(set(o)==covered,'OUTER_COVERAGE')
 for name in ('GATE11_INSTALLATION_ADMISSION_REQUEST.json','APPARMOR_SIGNED_INDEX_RECORD.json'):need(f[P+name]==(R/'work'/name).read_bytes(),'REQUEST_PIN')
 for x in r['archives'].values():
  bb=(R/'release'/x['file']).read_bytes();need(len(bb)==x['size'] and sha(bb)==x['sha256'],'RELEASE_PIN');readzip(bb)
 guest=strict((D/'gate11_freshness/MAC_GATE11_PROVENANCE_AUDIT.json').read_bytes())['guest'];arc=(D/'Archive(20261201-184227).zip').read_bytes();audit=(D/'gate11_retained/work/MAC_GATE11_ISOLATED_APT_AUDIT.json').read_bytes();row=a.apparmor_row(arc,audit,'/usr/bin/gpgv');need(row==record,'SIGNED_ROW_RECHECK');content=a.g.content_review(deb,row,guest['files'],('/usr/bin/zstd',sha(pathlib.Path('/usr/bin/zstd').read_bytes())));review=a.exact_matches(content,'apparmor');need(v==dict(review,signed_package=row,deb_sha256=sha(deb)),'CONTENT_REVIEW');need(disp==r['gate11_installation_disposition']==a.disposition(req,{'apparmor':review},'NOT_ESTABLISHED',True),'DISPOSITION')
 apt=get('GATE11_SUCCESS_INTAKE.json');need(apt==r['gate11_success_intake'] and apt['baseline_packages']==795 and apt['uid']==1000 and apt['manifest_checks']==61 and apt['apt']['inst']==apt['apt']['conf']==12 and apt['apt']['removals']==apt['apt']['upgrades']==0,'APT')
 mf=counts[MIR];mp=MIR+'/';need(all(mf[mp+k].strip()==val for k,val in {'attempt_1.http':b'200','attempt_1.exitcode':b'0','attempt_1.consent':b'GIVEN','attempt_1.result':b'VERIFIED_BYTES','exitcode':b'4','admission_launcher.exitcode':b'4','attempt_1.stderr':b''}.items()),'MIRROR_RESULT');need(mf[mp+'attempt_1.url'].decode().strip()=='https://ftp.fau.de/ubuntu-ports/'+row['filename'],'URL')
 t=(D/'Вставленный Markdown(20261201-193400).md').read_bytes();tail=t.decode().rsplit('bash "$HOME/Downloads/Run_DAY04_APPARMOR_MIRROR_RECOVERY.command"',1)[1];need('EVENT_SHA256='+events[RUN]['sha256'] in tail and events[MIR]['sha256'] in tail and all('Type '+k+': '+k in tail for k in ('LAB_GATE11_APPARMOR_DOWNLOAD_ONLY','LAB_GATE11_INSTALLATION_ADMISSION_REVIEW_ONLY','LAB_GATE11_APPARMOR_SIGNED_DEB_REVIEW')),'TERMINAL')
 qa=strict((R/'release/LAUNCHER_AUDIT_RECEIPTS.json').read_bytes());reg=[]
 for i in range(1,4):
  x=qa['runs']['final'+str(i)];bb=base64.b64decode(x['event_base64'],validate=True);need(sha(bb)==x['event_sha256'] and x['exitcode']==0,'QA_PIN');q=readzip(bb);p=next(k for k in q if k.endswith('/SHA256SUMS.txt')).removesuffix('SHA256SUMS.txt');c=manifest(q,p);need(c==111 and strict(q[p+'report.json'])['exitcode']==0,'QA_MANIFEST');counts2=sorted(int(n) for k,v in q.items() if k.endswith('.stderr') for n in re.findall(rb'^Ran (\d+) tests in ',v,re.M));need(counts2==[69,201,752],'QA_COUNTS');reg.append(dict(sha256=sha(bb),manifest_checks=c,counts=counts2,exitcode=0))
 result=dict(classification='APPARMOR_SIGNED_PACKAGE_RECONCILED_WITH_ARCHIVED_GUEST',outer_size=len(b),outer_sha256=sha(b),outer_files=len(o),events=events,terminal_sha256=sha(t),terminal_consents=3,http_status=200,deb_sha256=sha(deb),deb_sha512=receipt['sha512'],deb_size=len(deb),signed_row=row,content=content,disposition=disp,apt_intake=apt,regressions=reg,limitations=['Retained repository keyring, not independent freshness','Archived guest file hashes, not fresh or loaded kernel profile evidence','No package installed, no new SSH or full regressions','Vendor containerd.io provenance still absent'])
 (R/'apparmor_6.0.0~alpha1-0ubuntu4_arm64.deb').write_bytes(deb);(R/'MAC_GATE11_APPARMOR_SUCCESS_AUDIT.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps(result,indent=2));print('AUDIT_SHA256',sha((R/'MAC_GATE11_APPARMOR_SUCCESS_AUDIT.json').read_bytes()))
if __name__=='__main__':main()
