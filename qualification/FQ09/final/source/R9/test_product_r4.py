"""R4 changed mechanisms and mandatory real Firefox retry."""
import unittest,os,sqlite3,json,io,hashlib
from pathlib import Path
from contextlib import closing,redirect_stdout
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
import test_product as prior
import test_product_r3 as r3
from cybersec import cli
from cybersec.fq09_product import review_configured
from cybersec.fq09_paths import guard
from cybersec.fq08_review import review,render
from cybersec.fq08_historical import credit_ledger,concurrent_credit,accounting_consumer

class R4(unittest.TestCase):
 def setUp(self):
  self.f=prior.Product();self.f.setUp();self.addCleanup(self.f.doCleanups)
 def test_hardlink_and_fifo(self):
  for file,key in ((self.f.db,'CYBERSEC_FQ09_LEDGER'),(self.f.bundle,'CYBERSEC_FQ09_BUNDLE')):
   alias=self.f.root/'alias';os.link(file,alias)
   try:self.assertEqual(review_configured()['result'],'DENIED')
   finally:alias.unlink()
   os.mkfifo(alias)
   try:
    with patch.dict(os.environ,{key:str(alias)}):self.assertEqual(review_configured()['result'],'DENIED')
   finally:alias.unlink()
  self.assertEqual(review_configured()['result'],'PASS')
 def test_parent_replace(self):
  folder=self.f.root/'dir';folder.mkdir();path=folder/'bundle';path.write_bytes(b'old')
  with self.assertRaises(ValueError):
   with guard(path) as (_,fd,check):
    folder.rename(self.f.root/'moved');folder.mkdir();path.write_bytes(b'new');self.assertEqual(os.pread(fd,3,0),b'old')
 def test_sidecar_replace_during_review(self):
  with closing(sqlite3.connect(self.f.db)) as w:
   w.execute('PRAGMA journal_mode=WAL');w.execute('BEGIN IMMEDIATE');w.rollback()
   wal=Path(str(self.f.db)+'-wal');self.assertTrue(wal.exists());copy=self.f.root/'saved';copy.write_bytes(wal.read_bytes())
   with self.assertRaises(ValueError):
    with guard(self.f.db,sqlite=True):
     wal.rename(self.f.root/'original');copy.rename(wal)
   wal.unlink();(self.f.root/'original').rename(wal)
 def test_wal_missing_no_creation(self):
  with closing(sqlite3.connect(self.f.db)) as w:w.execute('PRAGMA journal_mode=WAL')
  before={x.name:x.read_bytes() for x in self.f.root.iterdir()};self.assertNotIn('ledger-wal',before)
  self.assertEqual(review_configured()['result'],'DENIED');self.assertEqual(before,{x.name:x.read_bytes() for x in self.f.root.iterdir()})
 def test_wal_live_readers(self):
  with closing(sqlite3.connect(self.f.db)) as w:
   w.execute('PRAGMA journal_mode=WAL');w.execute('PRAGMA wal_autocheckpoint=0');w.execute('BEGIN IMMEDIATE');w.execute('UPDATE receipts SET digest=?',('0'*64,));wal=Path(str(self.f.db)+'-wal');before=(self.f.db.read_bytes(),wal.read_bytes())
   with ThreadPoolExecutor(max_workers=8) as pool:out=list(pool.map(lambda _:review_configured(),range(16)))
   self.assertTrue(all(x['result']=='PASS' for x in out));self.assertTrue(w.in_transaction);self.assertEqual(before,(self.f.db.read_bytes(),wal.read_bytes()));w.rollback()
 def test_historical_cli_profiles(self):
  for profile in ('persistent','canonical'):
   path=self.f.root/profile
   if profile=='persistent':credit_ledger.Ledger(path).approve('slot','a'*64,1)
   else:concurrent_credit.Ledger(path).approve('slot','a'*64,['test_one'])
   before=path.read_bytes();expected=accounting_consumer.snapshot(path,profile=profile)
   with redirect_stdout(io.StringIO()) as out:self.assertEqual(cli.main(['fq08-review','--ledger',str(path),'--profile',profile]),0)
   self.assertEqual(json.loads(out.getvalue()),json.loads(json.dumps(expected)));self.assertEqual(expected['production'],'BLOCKED/NO-GO');self.assertEqual(path.read_bytes(),before)
   self.assertEqual(review(path,profile),expected);self.assertEqual(json.loads(render(path,profile)['json'])['production'],'BLOCKED/NO-GO');self.assertEqual(path.read_bytes(),before)
  missing=self.f.root/'missing'
  with redirect_stdout(io.StringIO()) as out:self.assertEqual(cli.main(['fq08-review','--ledger',str(missing),'--profile','canonical']),1)
  self.assertFalse(missing.exists());self.assertEqual(json.loads(out.getvalue())['result'],'DENIED')
 def test_publication_cli_no_create(self):
  from cybersec.fq08_historical import publication_ledger,publication_audit
  root=self.f.root/'pub';root.mkdir()
  with redirect_stdout(io.StringIO()) as out:self.assertEqual(cli.main(['fq08-publication-review','--root',str(root)]),1)
  self.assertFalse(list(root.iterdir()))
  pdf,manifest=publication_ledger.publish({},root,'r4');expected=publication_audit.inspect(root)
  for tamper in (False,True):
   if tamper:pdf.write_bytes(b'changed');expected=publication_audit.inspect(root)
   before={str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()}
   with redirect_stdout(io.StringIO()) as out:self.assertEqual(cli.main(['fq08-publication-review','--root',str(root)]),0)
   self.assertEqual(json.loads(out.getvalue()),expected);self.assertEqual(expected['operations']['r4'],'BOUND_INVALID' if tamper else 'BOUND_VALID');self.assertEqual(before,{str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()})
 def test_firefox_e2e(self):r3.R3.test_firefox_e2e(self)
if __name__=='__main__':unittest.main(verbosity=2)
