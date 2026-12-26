"""R5 targeted regressions. Historical browser matrix intentionally not rerun."""
import unittest, io, json, os, hashlib, sqlite3, fcntl, shutil, subprocess, sys
from pathlib import Path
from contextlib import closing, redirect_stdout
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from pypdf import PdfReader
import test_product as prior
from cybersec import cli
from cybersec.fq09_product import review_configured
from cybersec.fq09_paths import guard
from cybersec.fq08_review import publication, publication_exit
from cybersec.fq08_historical import publication_ledger as ledger, publication_audit, accounting_consumer, accounting_reporting, credit_ledger, concurrent_credit

def files(root):
 return {str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file() and not p.is_symlink()}

class R5(unittest.TestCase):
 def setUp(self):
  self.f=prior.Product(); self.f.setUp(); self.addCleanup(self.f.doCleanups)
 def publish(self):
  root=self.f.root/'pub'; p,m=ledger.publish({},root,'first'); return root,p,m
 def pub_cli(self,root,expected):
  before=files(root)
  with redirect_stdout(io.StringIO()) as out: self.assertEqual(cli.main(['fq08-publication-review','--root',str(root)]),expected)
  self.assertEqual(files(root),before); return json.loads(out.getvalue())
 def test_publication_bound_invalid(self):
  root,p,m=self.publish(); self.assertEqual(self.pub_cli(root,0),publication_audit.inspect(root))
  p.write_bytes(b'tampered'); r=self.pub_cli(root,1); self.assertEqual(r,publication_audit.inspect(root)); self.assertEqual(r['operations']['first'],'BOUND_INVALID');self.assertEqual(r['production'],'BLOCKED/NO-GO')
 def test_publication_legacy_prepared_orphan(self):
  root,p,m=self.publish(); path=root/'ledger.json'; orig=json.loads(path.read_text())
  for status,bound,want in [('COMMITTED',False,'LEGACY_UNBOUND'),('PREPARED',True,'PREPARED_BOUND_REVIEW'),('PREPARED',False,'PREPARED_REVIEW')]:
   state=json.loads(json.dumps(orig));r=state['operations']['first'];r['status']=status
   if status!='COMMITTED':state['current']=None
   if not bound:r.pop('binding')
   path.write_text(json.dumps(state));result=self.pub_cli(root,1); self.assertEqual(result,publication_audit.inspect(root));self.assertEqual(result['operations']['first'],want)
  path.write_text(json.dumps(orig));(root/'generation-orphan').mkdir();self.assertEqual(self.pub_cli(root,1)['orphans'],['generation-orphan'])
 def test_publication_cancelled_and_empty(self):
  root,p,m=self.publish(); path=root/'ledger.json';s=json.loads(path.read_text());s['operations']['aborted']={'digest':'a'*64,'generation':'generation-aborted','status':'CANCELLED'};path.write_text(json.dumps(s));r=self.pub_cli(root,0);self.assertEqual(r['operations']['aborted'],'CANCELLED_RETAINED')
  empty=self.f.root/'empty';empty.mkdir();(empty/'.publication.lock').touch();r=self.pub_cli(empty,1);self.assertEqual(r['operations'],{});self.assertFalse((empty/'ledger.json').exists())
 def test_publication_symlink_hardlink_and_lock(self):
  root,p,m=self.publish();other=self.f.root/'saved';p.rename(other);p.symlink_to(other)
  try:self.assertEqual(self.pub_cli(root,1)['result'],'DENIED')
  finally:p.unlink();other.rename(p)
  alias=self.f.root/'alias';os.link(p,alias)
  try:self.assertEqual(self.pub_cli(root,1)['result'],'DENIED')
  finally:alias.unlink()
  with (root/'.publication.lock').open('rb') as lock:
   fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);self.assertEqual(self.pub_cli(root,1)['result'],'DENIED')
  self.assertEqual(self.pub_cli(root,0)['operations']['first'],'BOUND_VALID')
 def test_publication_transient_replacement(self):
  root,p,m=self.publish();original=publication_audit.inspect
  def attack(snapshot):
   moved=root/'generation-moved';p.parent.rename(moved);p.parent.mkdir();p.parent.rmdir();moved.rename(p.parent)
   return original(snapshot)
  with patch.object(publication_audit,'inspect',side_effect=attack):self.assertEqual(self.pub_cli(root,1)['result'],'DENIED')
  self.assertEqual(self.pub_cli(root,0)['operations']['first'],'BOUND_VALID')
 def test_guard_transient_and_inplace(self):
  target=self.f.root/'probe';target.write_bytes(b'old');other=self.f.root/'other'
  with self.assertRaises(ValueError):
   with guard(target):target.rename(other);target.write_bytes(b'new');target.unlink();other.rename(target)
  with self.assertRaises(ValueError):
   with guard(target):
    s=target.stat();target.write_bytes(b'new');target.write_bytes(b'old');os.utime(target,ns=(s.st_atime_ns,s.st_mtime_ns))
  self.assertEqual(target.read_bytes(),b'old')
 def test_product_transient_sqlite_path(self):
  from cybersec.fq09 import chain
  original=chain.inspect
  def attack(c):
   result=original(c);saved=self.f.root/'saved';self.f.db.rename(saved);self.f.db.write_bytes(b'other');self.f.db.unlink();saved.rename(self.f.db);return result
  with patch.object(chain,'inspect',side_effect=attack):self.assertEqual(review_configured()['result'],'DENIED')
  self.assertEqual(self.f.before,self.f.db.read_bytes());self.assertEqual(review_configured()['result'],'PASS')
 def test_wal_transient_and_live(self):
  with closing(sqlite3.connect(self.f.db)) as w:
   w.execute('PRAGMA journal_mode=WAL');w.execute('PRAGMA wal_autocheckpoint=0');w.execute('BEGIN IMMEDIATE');w.execute('UPDATE receipts SET digest=?',('0'*64,));wal=Path(str(self.f.db)+'-wal');before=(self.f.db.read_bytes(),wal.read_bytes())
   with ThreadPoolExecutor(max_workers=8) as pool:out=list(pool.map(lambda _:review_configured(),range(16)))
   self.assertTrue(all(x['result']=='PASS' for x in out));self.assertEqual(before,(self.f.db.read_bytes(),wal.read_bytes()))
   with self.assertRaises(ValueError):
    with guard(self.f.db,sqlite=True):
     saved=self.f.root/'saved';wal.rename(saved);wal.write_bytes(b'new');wal.unlink();saved.rename(wal)
   w.rollback()
 def test_historical_report_cli(self):
  for profile in ('persistent','canonical'):
   path=self.f.root/profile
   if profile=='persistent':credit_ledger.Ledger(path).approve('Тест é Ω','a'*64,1)
   else:concurrent_credit.Ledger(path).approve('Тест é Ω','a'*64,['test_one'])
   before=files(self.f.root);expected=accounting_reporting.render(path,profile=profile)
   for fmt in ('json','html','dashboard','pdf','native-pdf'):
    args=[sys.executable,'-B','-W','error::ResourceWarning','-W','error::DeprecationWarning','-m','cybersec','fq08-report-review','--ledger',str(path),'--profile',profile,'--format',fmt]
    if fmt=='native-pdf':args+=['--font',os.environ.get('FQ08_FONT','/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf')]
    run=subprocess.run(args,capture_output=True,timeout=20);self.assertEqual(run.returncode,0,run.stderr.decode())
    if fmt=='json':self.assertEqual(json.loads(run.stdout),json.loads(expected['json']))
    elif fmt=='html':self.assertEqual(run.stdout.decode().rstrip('\n'),expected['html'])
    elif fmt=='dashboard':self.assertEqual(json.loads(run.stdout),expected['dashboard'])
    else:
     payload=''.join(''.join(p.extract_text().splitlines()) for p in PdfReader(io.BytesIO(run.stdout)).pages);self.assertEqual(json.loads(payload),json.loads(expected['json']))
   self.assertEqual(files(self.f.root),before)
 def test_historical_report_denial(self):
  path=self.f.root/'missing';args=[sys.executable,'-B','-m','cybersec','fq08-report-review','--ledger',str(path),'--profile','canonical','--format','pdf'];r=subprocess.run(args,capture_output=True,timeout=10);self.assertEqual(r.returncode,1);self.assertFalse(r.stdout);self.assertFalse(path.exists());self.assertEqual(json.loads(r.stderr)['production'],'BLOCKED/NO-GO')
 def test_original_historical_pins(self):
  pins=json.loads(Path(__file__).with_name('historical_r3_pins.json').read_text());root=Path(accounting_consumer.__file__).parent
  for n,pin in pins.items():self.assertEqual(hashlib.sha256((root/n).read_bytes()).hexdigest(),pin)
  self.assertEqual(len(pins),15)
if __name__=='__main__':unittest.main(verbosity=2)
