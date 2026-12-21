import sys,json,pathlib,zipfile
D=pathlib.Path(__file__).parent; B=D.parent
sys.path[:0]=[str(D/'work')]+[str(B/n/'work') for n in ('gate11_retained','gate11_isolated_apt','gate11_keyring','gate11_acquisition','gate11_freshness','gate11','cross_scope','current_index')]
import gate11_admission as a
r=a.r; e=a.e
read=lambda n:(D/'work'/n).read_bytes()
guest=e.strict((B/'gate11_freshness/MAC_GATE11_PROVENANCE_AUDIT.json').read_bytes())['guest'];worker=(B/'current_index/work/retained_dpkg.py').read_bytes();index=(B/'gate11_retained/work/current_projection.Packages').read_bytes()
pkg,intake=a.intake(read(a.RUN+'.zip'),read('MAC_GATE11_RETAINED_APT_SUCCESS_AUDIT.json'),guest,worker,index)
arc=(B/'Archive(20261201-184227).zip').read_bytes();audit=(B/'gate11_retained/work/MAC_GATE11_ISOLATED_APT_AUDIT.json').read_bytes();files,_,_=r.input_archive(arc,audit);chain=e.strict(files[r.PRE+'CURRENT_REPOSITORY.json']);req=a.request(pkg,guest,chain);row=a.apparmor_row(arc,audit,'/usr/bin/gpgv');result=a.disposition(req,{},'NOT_ESTABLISHED');result['apparmor_signed_index_record']=row;result['archived_guest_simulation']=intake;result['containerd_vendor_input']='NOT_PROVIDED';result['apparmor_deb_input']='NOT_PROVIDED';(D/'qa/reference.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');(D/'work/GATE11_INSTALLATION_ADMISSION_REQUEST.json').write_text(json.dumps(req,indent=2,sort_keys=True)+'\n');(D/'work/APPARMOR_SIGNED_INDEX_RECORD.json').write_text(json.dumps(row,indent=2,sort_keys=True)+'\n');print(json.dumps(result,indent=2))
