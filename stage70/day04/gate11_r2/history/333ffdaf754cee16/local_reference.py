import sys,os,zipfile,tempfile,json,hashlib,subprocess,pathlib
P=pathlib.Path;D=P(__file__).parent
sys.path[:0]=[str(D/'work'),'/mnt/data/gate11_keyring/work','/mnt/data/gate11_acquisition/work','/mnt/data/gate11_freshness/work','/mnt/data/gate11/work','/mnt/data/cross_scope/work','/mnt/data/current_index/work']
import gate11_isolated_apt as a,gate11_acquisition as g,external_trust as ext,raw_evidence as raw,freshness as f,evidence_intake as e,current_index as ci,retained_dpkg as deb
base=P('/mnt/data');out=D/'qa';expected=e.strict((base/'current_index/work/retained_expected.json').read_bytes());guest=e.strict(zipfile.ZipFile(base/'Archive(20261201-143658).zip').read('PREFLIGHT_EVIDENCE/DAY04_BOOT_RECOVERY_5di18frp/ubuntu_index_guest_report.json'));status=e.archive((base/'current_index/work/mac_baseline_delta.zip').read_bytes())['PREFLIGHT_EVIDENCE/'+ci.RUN+'/dpkg.status'];assert e.sha(status)==ci.STATUS_PIN
archive=e.archive(ext.check_pin((base/'Archive(20261201-130107).zip').read_bytes(),ext.PIN,ext.SIZE))
with tempfile.TemporaryDirectory() as td:
 d=P(td);seg=d/'segments';seg.mkdir();idx=e.strict(ext.check_pin(archive[ext.SEG+'RAW_INDEX.json'],ext.INDEX))
 for n in ['RAW_INDEX.json']+[x['name'] for x in idx['parts']]:raw.put(seg/n,archive[ext.SEG+n])
 dest=d/'retained';raw.restore(seg,ext.INDEX,raw.pins(expected),dest,guest['before']);key=f.read_file(dest,'keyring.gpg',2*1024**2);assert e.sha(key)==a.k.OLD;indices=[]
 for s in f.SUITES:
  b=f.read_file(dest,f.sr.PREFIX+s+'_InRelease',2*1024**2);body,_=f.gpg_verify(b,key,f.sr.FPR,'/usr/bin/gpgv');hashes,_=deb.release_hashes(body,s)
  for c in f.sr.COMPS:
   rel=c+'/binary-arm64/Packages';b=f.read_file(dest,f.sr.PREFIX+s+'_'+rel.replace('/','_'),ci.LIMIT);deb.check_index(b,hashes[rel]);indices.append((s+'_'+c,b))
 selected=g.select(indices);p=g.plan(selected,status);assert p['relationship_satisfied'];index=a.projection(indices,selected);(D/'work/historical_projection.Packages').write_bytes(index);(D/'work/historical_plan.json').write_text(json.dumps(p,sort_keys=True));(d/'status').write_bytes(status);(d/'index').write_bytes(index);(d/'items').write_text(json.dumps(a.items_for(p)));(d/'guest.py').write_text(a.GUEST+'\nimport sys,json\nfrom pathlib import Path\nd=Path(sys.argv[1]);print(json.dumps(isolated_apt_simulation((d/"status").read_bytes(),(d/"index").read_bytes(),json.loads((d/"items").read_text()))))\n');d.chmod(0o755)
 q=subprocess.run([sys.executable,'-I','-B',str(d/'guest.py'),str(d)],user=65533,group=65533,extra_groups=[],capture_output=True,timeout=80);(out/'reference.stdout').write_bytes(q.stdout);(out/'reference.stderr').write_bytes(q.stderr);(out/'reference.exitcode').write_text(str(q.returncode));print(q.returncode,q.stderr.decode(),q.stdout.decode()[-4000:]);assert q.returncode==0;v=json.loads(q.stdout);assert v['exitcode']==0;v['review']=g.apt_review(v['stdout'],p);v['classification']='HISTORICAL_SIGNED_INDEX_PROJECTION_DEBIAN_LOCAL_NOT_UBUNTU';(out/'reference.json').write_text(json.dumps(v,indent=2));print('PASS',len(index),len(a.items_for(p)))
