import gzip, json, os, shutil, subprocess, tempfile, unittest, zipfile
from pathlib import Path
from unittest.mock import patch
import reacquire as r

class Transport(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.d=Path(self.t.name);self.n='a'*64;self.receipt=dict(r.blocked(),schema=r.SCHEMA,nonce=self.n,loaded_policy_observation='UNREADABLE',errors={});self.data={'dpkg-status':b'package','boot-id':b''};self.p=self.d/'parts';self.pin=r.pack(self.p,self.data,self.receipt)['index_sha256']
 def restore(self,pin=None,nonce=None):return r.restore(self.p,pin or self.pin,nonce or self.n)
 def alter(self,f):
  p=self.p/'NEW_RAW_INDEX.json';x=json.loads(p.read_bytes());f(x);b=r.canonical(x);p.write_bytes(b);return r.sha(b)
 def test_roundtrip(self):self.assertEqual(self.restore()[0],self.data)
 def test_wrong_nonce(self):self.assertRaises(ValueError,self.restore,None,'b'*64)
 def test_pin(self):self.assertRaises(ValueError,self.restore,'0'*64)
 def test_tamper(self):p=self.p/'NEW_RAW_PART_000.zip';p.write_bytes(p.read_bytes()+b'x');self.assertRaises(ValueError,self.restore)
 def test_missing(self):(self.p/'NEW_RAW_PART_000.zip').unlink();self.assertRaises(OSError,self.restore)
 def test_order(self):self.assertRaises(ValueError,self.restore,self.alter(lambda x:x['parts'].reverse()))
 def test_path_escape(self):self.assertRaises(ValueError,self.restore,self.alter(lambda x:x['records'][0].update(name='../x')))
 def test_duplicate(self):self.assertRaises(ValueError,self.restore,self.alter(lambda x:x['records'].append(x['records'][0])))
 def test_extra(self):(self.p/'extra').write_bytes(b'x');self.assertRaises(ValueError,self.restore)
 def test_symlink(self):p=self.p/'NEW_RAW_PART_000.zip';p.rename(self.d/'x');p.symlink_to(self.d/'x');self.assertRaises(OSError,self.restore)
 def test_admission_forgery(self):self.assertRaises(ValueError,self.restore,self.alter(lambda x:x['receipt'].update(installation_authorized=True)))
 def test_original_forgery(self):self.assertRaises(ValueError,self.restore,self.alter(lambda x:x['receipt'].update(historical_raw_status='RECOVERED')))
 def test_no_overwrite(self):self.assertRaises(FileExistsError,r.pack,self.p,self.data,self.receipt)
 def test_split(self):
  p=self.d/'large';b=b'x'*(r.CHUNK+1);v=r.pack(p,{'big':b},self.receipt);self.assertEqual(v['parts'],2);self.assertTrue(all(q.stat().st_size<10_000_000 for q in p.glob('*.zip')));self.assertEqual(r.restore(p,v['index_sha256'],self.n)[0]['big'],b)

class Observation(unittest.TestCase):
 def setUp(self):self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.d=Path(self.t.name);self.cache=self.d/'cache';self.cache.mkdir();self.n='a'*64;self.data={v:b'x' for v in r.FIXED.values()};self.data[r.FIXED['os-release']]=b'ID=ubuntu\n';self.data[r.FIXED['boot-id']]=b'boot-id'
 def read(self,p,limit=32_000_000):return self.data[str(p)]
 def test_readonly_candidate(self):
  out=self.d/'out';v=r.collect(out,self.n,self.read,self.cache);f,x=r.restore(out,v['index_sha256'],self.n);self.assertEqual(f['boot-id'],b'boot-id');self.assertFalse(x['kernel_confinement_verified']);self.assertEqual(x['loaded_policy_observation'],'READABLE')
 def test_unreadable(self):
  def read(p,limit=32_000_000):
   if p==r.FIXED['apparmor-profiles']:raise PermissionError()
   return self.read(p,limit)
  out=self.d/'out';v=r.collect(out,self.n,read,self.cache);f,x=r.restore(out,v['index_sha256'],self.n);self.assertNotIn('apparmor-profiles',f);self.assertEqual(x['loaded_policy_observation'],'UNREADABLE')
 def test_drift(self):
  n=0
  def read(p,limit=32_000_000):
   nonlocal n
   if p==r.FIXED['boot-id']:n+=1;return str(n).encode()
   return self.read(p,limit)
  self.assertRaises(ValueError,r.collect,self.d/'out',self.n,read,self.cache)
 def test_wrong_os(self):self.data[r.FIXED['os-release']]=b'ID=debian\n';self.assertRaises(ValueError,r.collect,self.d/'out',self.n,self.read,self.cache)
 def test_cache_scope(self):
  good='download.docker.com_linux_ubuntu_dists_stonking_InRelease';(self.cache/good).write_bytes(b'x');(self.cache/'private_file').write_bytes(b'x');self.data[str(self.cache/good)]=b'candidate';out=self.d/'out';v=r.collect(out,self.n,self.read,self.cache);f,_=r.restore(out,v['index_sha256'],self.n);self.assertEqual(f['apt-'+good],b'candidate');self.assertNotIn('apt-private_file',f)
 def test_duplicate_control(self):self.assertRaises(ValueError,r.paragraphs,b'Package: a\nPackage: b\n')
 def test_legacy_loss_stays_blocked(self):self.assertEqual(r.blocked()['historical_raw_sha256'],r.raw.ORIGINAL.sha256);self.assertTrue(r.blocked()['historical_errors_retained']);self.assertFalse(r.blocked()['installation_authorized'])

class SignedFixture(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.t=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.t.cleanup);cls.d=Path(cls.t.name);cls.gpg=shutil.which('gpg');cls.gpgv=shutil.which('gpgv');assert cls.gpg and cls.gpgv,'GnuPG required for strict suite';cls.home=cls.d/'home';cls.home.mkdir(mode=0o700)
  def g(*a,data=None):return subprocess.run([cls.gpg,'--homedir',str(cls.home),'--batch','--pinentry-mode','loopback','--passphrase','',*a],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=True).stdout
  cls.g=staticmethod(g);g('--quick-generate-key','R4 test fixture <r4@fixture.invalid>','ed25519','sign','1d');cls.fp=next(x.split(':')[9] for x in g('--with-colons','--list-keys').decode().splitlines() if x.startswith('fpr:'));cls.key=g('--export',cls.fp);cls.keypin=r.sha(cls.key);cls.deb=b'fictional fixture deb bytes';cls.status=b'Package: containerd.io\nStatus: install ok installed\nVersion: 1.0\nArchitecture: arm64\n';cls.index=gzip.compress(('Package: containerd.io\nVersion: 1.0\nArchitecture: arm64\nFilename: pool/stable/arm64/containerd.io_1.0_arm64.deb\nSize: %d\nSHA256: %s\nDepends: libc6\n'%(len(cls.deb),r.sha(cls.deb))).encode());cls.release=('Suite: fixture\nCodename: fixture\nArchitectures: arm64\nComponents: stable\nDate: Tue, 01 Dec 2026 10:00:00 UTC\nSHA256:\n %s %d stable/binary-arm64/Packages.gz\n'%(r.sha(cls.index),len(cls.index))).encode();cls.signed=g('--armor','--clearsign',data=cls.release)
 def run_chain(self,**changes):
  a=dict(inrelease=self.signed,index=self.index,deb=self.deb,keyring=self.key,keypin=self.keypin,suite='fixture',arch='arm64',version='1.0',status=self.status,gpgv=self.gpgv,fingerprint=self.fp);a.update(changes);return r.verify_chain(**a)
 def test_signed_chain(self):x=self.run_chain();self.assertTrue(x['signature_verified']);self.assertFalse(x['independent_vendor_trust']);self.assertFalse(x['oci_closure_verified']);self.assertEqual(x['freshness'],'NOT_ESTABLISHED');self.assertEqual(x['production'],'BLOCKED/NO-GO')
 def test_bad_key(self):self.assertRaises(ValueError,self.run_chain,keypin='0'*64)
 def test_bad_signer(self):self.assertRaises(ValueError,self.run_chain,fingerprint='A'*40)
 def test_bad_signature(self):self.assertRaises(ValueError,self.run_chain,inrelease=self.signed.replace(b'Suite: fixture',b'Suite: changed'))
 def test_bad_index(self):self.assertRaises(ValueError,self.run_chain,index=self.index+b'x')
 def test_bad_deb(self):self.assertRaises(ValueError,self.run_chain,deb=self.deb+b'x')
 def test_suite(self):self.assertRaises(ValueError,self.run_chain,suite='other')
 def test_version(self):self.assertRaises(ValueError,self.run_chain,version='2.0')
 def test_installed(self):self.assertRaises(ValueError,self.run_chain,status=self.status.replace(b'install ok installed',b'deinstall ok config-files'))
 def test_signed_wrong_path(self):x=self.g('--armor','--clearsign',data=self.release.replace(b'stable/binary-arm64/Packages.gz',b'other/Packages.gz'));self.assertRaises(ValueError,self.run_chain,inrelease=x)

class AcquisitionFixture(SignedFixture):
 def test_download_order_and_transport(self):
  paths=[];vals={'dists/fixture/InRelease':self.signed,'dists/fixture/stable/binary-arm64/Packages.gz':self.index,'pool/stable/arm64/containerd.io_1.0_arm64.deb':self.deb}
  def fetch(p,limit):paths.append(p);return vals[p]
  with tempfile.TemporaryDirectory() as td,patch.object(r,'CANDIDATE_PIN',self.keypin),patch.object(r,'signature',side_effect=lambda ir,k,kp,g,*a: self._signature(ir,k,kp,g)):
   # Explicit fixture signing fingerprint, never used in CLI.
   out=Path(td)/'transport';x=r.acquire_vendor({'dpkg-status':self.status},{'nonce':'a'*64},out,'fixture','arm64','1.0',self.key,self.gpgv,fetch);files,receipt=r.restore(out,x['index_sha256'],'a'*64);self.assertEqual(files['vendor-containerd.deb'],self.deb);self.assertFalse(receipt['independent_vendor_trust']);self.assertEqual(paths,list(vals))
 def _signature(self,ir,k,kp,g):return self._real_signature(ir,k,kp,g,self.fp)
 _real_signature=staticmethod(r.signature)
 def test_reject_key_before_network(self):
  with tempfile.TemporaryDirectory() as td:self.assertRaises(ValueError,r.acquire_vendor,{'dpkg-status':self.status},{'nonce':'a'*64},Path(td)/'o','fixture','arm64','1.0',b'wrong',self.gpgv,lambda *a: self.fail('unexpected network'))
 def test_bad_index_no_deb(self):
  def fetch(p,limit):
   if p.endswith('InRelease'):return self.signed
   if p.endswith('Packages.gz'):return self.index+b'bad'
   self.fail('downloaded unverified package')
  with tempfile.TemporaryDirectory() as td,patch.object(r,'CANDIDATE_PIN',self.keypin),patch.object(r,'signature',side_effect=lambda ir,k,kp,g,*a:self._real_signature(ir,k,kp,g,self.fp)):
   self.assertRaises(ValueError,r.acquire_vendor,{'dpkg-status':self.status},{'nonce':'a'*64},Path(td)/'o','fixture','arm64','1.0',self.key,self.gpgv,fetch)
 def test_network_scope(self):self.assertRaises(ValueError,r.fetch,'https://evil.invalid/x',100)
 def test_network_traversal(self):self.assertRaises(ValueError,r.fetch,'pool/../x.deb',100)
