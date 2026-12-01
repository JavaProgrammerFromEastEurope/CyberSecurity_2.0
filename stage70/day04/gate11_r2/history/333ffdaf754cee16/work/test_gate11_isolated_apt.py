import unittest,json,tempfile,hashlib,copy,os,base64,zlib
from pathlib import Path
from unittest.mock import patch
import gate11_isolated_apt as a
H=Path(__file__).parent
P=json.loads((H/'historical_plan.json').read_text());INDEX=(H/'historical_projection.Packages').read_bytes();SELECT={x['package']:x for x in P['packages']}
# Exact original selected stanzas; the source names are retained from the signed-index review.
def indices():
 rows=[]
 for b in INDEX.split(b'\n\n'):
  if not b:continue
  name=next(x for x in b.splitlines() if x.startswith(b'Package: ')).split(b': ',1)[1].decode();rows.append((SELECT[name]['sources'][0],b+b'\n\n'))
 return rows
class Isolated(unittest.TestCase):
 def test_projection(self):self.assertEqual(a.projection(indices(),SELECT),INDEX)
 def test_pin(self):self.assertEqual(a.e.sha(INDEX),'d45b3b14846753dcae8f5d9052a20f52a2284681b38603438c1e0e3a8dfa01b9')
 def test_coverage(self):
  with self.assertRaisesRegex(ValueError,'COVERAGE'):a.projection(indices()[:-1],SELECT)
 def test_missing_plan(self):
  p=dict(SELECT);p.pop('crun')
  with self.assertRaisesRegex(ValueError,'COVERAGE'):a.projection(indices(),p)
 def test_changed_hash(self):
  p=copy.deepcopy(SELECT);p['crun']['sha512']='0'*128
  with self.assertRaisesRegex(ValueError,'BINDING'):a.projection(indices(),p)
 def test_changed_relations(self):
  p=copy.deepcopy(SELECT);p['crun']['relationships']['Depends']='invalid'
  with self.assertRaisesRegex(ValueError,'BINDING'):a.projection(indices(),p)
 def test_wrong_source(self):
  rows=indices();rows[0]=('unapproved',rows[0][1])
  with self.assertRaisesRegex(ValueError,'BINDING'):a.projection(rows,SELECT)
 def test_equivocation(self):
  rows=indices();rows.append((rows[0][0],rows[0][1].rstrip()+b'\nX-Review: extra\n\n'))
  with self.assertRaisesRegex(ValueError,'EQUIVOCATION'):a.projection(rows,SELECT)
 def test_exact_duplicate(self):self.assertEqual(a.projection(indices()+indices(),SELECT),INDEX)
 def test_plan_items(self):self.assertEqual(len(a.items_for(P)),12)
 def test_plan_blocked(self):
  with self.assertRaisesRegex(ValueError,'DEPENDENCY'):a.items_for(dict(P,relationship_satisfied=False))
 def test_install_authorized_rejected(self):
  with self.assertRaisesRegex(ValueError,'DEPENDENCY'):a.items_for(dict(P,install_authorized=True))
 def test_runtime_rejected(self):
  with self.assertRaisesRegex(ValueError,'DEPENDENCY'):a.items_for(dict(P,runtime='runc'))
 def test_containerd_removal_rejected(self):
  with self.assertRaisesRegex(ValueError,'DEPENDENCY'):a.items_for(dict(P,containerd_io_retained=False))
 def test_duplicate_plan_rejected(self):
  with self.assertRaisesRegex(ValueError,'COVERAGE'):a.items_for(dict(P,packages=P['packages']+[P['packages'][0]]))
 def result(self):
  exp={'uid':1000,'dpkg_status':P['baseline_sha256']};nonce='a'*64;txt='\n'.join(f'{kind} {x["package"]} ({x["version"]} localhost [arm64])' for kind in ('Inst','Conf') for x in P['packages']);v=dict(nonce=nonce,before=exp,after=exp,uid=1000,status_sha256=exp['dpkg_status'],index_sha256=a.e.sha(INDEX),argv=['/usr/bin/apt-get','-s','--no-download','--no-remove','--no-upgrade','--no-install-recommends','install',*a.items_for(P)],exitcode=0,network_sources=0,simulation_only=True,installation_authorized=False,stderr='',stdout=txt,private_root='/tmp/day04_isolated_apt_abc123');return v,exp,nonce
 def test_result(self):
  v,exp,n=self.result();self.assertEqual(a.verify_result(v,P,INDEX,exp,n)['inst'],12)
 def test_nonce(self):
  v,exp,n=self.result();v['nonce']='b'*64
  with self.assertRaisesRegex(ValueError,'BINDING'):a.verify_result(v,P,INDEX,exp,n)
 def test_wrong_index(self):
  v,exp,n=self.result();v['index_sha256']='0'*64
  with self.assertRaisesRegex(ValueError,'BINDING'):a.verify_result(v,P,INDEX,exp,n)
 def test_nonzero(self):
  v,exp,n=self.result();v['exitcode']=100
  with self.assertRaisesRegex(ValueError,'RESULT'):a.verify_result(v,P,INDEX,exp,n)
 def test_network_sources(self):
  v,exp,n=self.result();v['network_sources']=1
  with self.assertRaisesRegex(ValueError,'RESULT'):a.verify_result(v,P,INDEX,exp,n)
 def test_extra_install(self):
  v,exp,n=self.result();v['stdout']+='\nInst runc (1 localhost [arm64])'
  with self.assertRaisesRegex(ValueError,'EXTRA'):a.verify_result(v,P,INDEX,exp,n)
 def test_remove(self):
  v,exp,n=self.result();v['stdout']+='\nRemv containerd.io [1]'
  with self.assertRaisesRegex(ValueError,'REMOVAL'):a.verify_result(v,P,INDEX,exp,n)
 def test_diagnostics(self):
  v,exp,n=self.result();v['stderr']='warning'
  with self.assertRaisesRegex(ValueError,'DIAGNOSTICS'):a.verify_result(v,P,INDEX,exp,n)
 def test_no_capture_without_consent(self):
  exp={'uid':1000,'dpkg_status':P['baseline_sha256']};gst={'before':exp,'after':exp};worker=Path(a.g.deb.__file__).read_bytes();calls=[]
  with tempfile.TemporaryDirectory() as td,patch.object(a.raw,'capture') as capture:
   def consent(t):calls.append(t);raise ValueError('CONSENT')
   with self.assertRaisesRegex(ValueError,'CONSENT'):a.simulate_guest(gst,worker,P,INDEX,Path(td),consent)
   capture.assert_not_called();self.assertEqual(len(calls),1);self.assertEqual((Path(td)/'APT_SIMULATION_PROJECTION.Packages').read_bytes(),INDEX)
 def test_guest_requires_nonroot(self):
  if os.getuid()==0:
   ns={};exec(a.GUEST,ns)
   with self.assertRaisesRegex(ValueError,'NONROOT'):ns['isolated_apt_simulation'](b'',b'',[])
  else:
   ns={};exec(a.GUEST,ns)
   with self.assertRaisesRegex(ValueError,'INPUT'):ns['isolated_apt_simulation'](b'',b'',[])
