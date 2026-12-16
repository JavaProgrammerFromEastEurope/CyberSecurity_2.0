"""Targeted R6 tests; no completed browser or publication matrix replay."""
import base64, hashlib, io, json, os, sqlite3, subprocess, sys, unittest, zipfile
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from pypdf import PdfReader
import test_product as prior
import verify_r5 as v5
import verify_r6 as v6
from cybersec import cli
from cybersec.fq09_product import review_configured
from cybersec.fq09_vfs import snapshot, memory_connection
from cybersec.fq08_review import review, render
from cybersec.fq08_historical import accounting_consumer, accounting_reporting, credit_ledger, concurrent_credit
ROOT=Path(__file__).parent
PIN5='2875d2aa8c004f82eefd0a9058fe8d887a034246c278b5203af4f6210d0231ba'

def zip_bytes(f):
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
        for n,b in f.items():z.writestr(n,b)
    return out.getvalue()
def remanifest(f):
    f['SHA256SUMS.txt']=''.join(f'{v6.sha(b)}  ./{n}\n' for n,b in sorted(f.items()) if n!='SHA256SUMS.txt').encode();return zip_bytes(f)
def fixture():
    # Synthetic validator test input only; never exported as actual host evidence.
    raw=remanifest({'test_product_r6.py':Path(__file__).read_bytes()});pin=v6.sha(raw);src=v6.source(raw,pin);m,tests,entries=src
    f={'source_manifest.txt':m,'source_check.txt':''.join(f'./{n}: OK\n' for n in entries).encode(),'schema.txt':b'FQ09-PRODUCT/2-R6\n','overall.exit':b'0\n','environment.txt':b'Linux synthetic test fixture\nPython 3.13\n','dependencies.txt':b'Ed25519 preflight PASS\nR6 strict snapshot capability: sqlite3.deserialize=True\n'}
    for i in (1,2,3):
        f[f'run_{i}.exit']=b'0\n';f[f'run_{i}.stdout']=b''
        f[f'run_{i}.stderr']=(''.join(f'{t} (__main__.R6.{t}) ... ok\n' for t in sorted(tests))+'\n'+'-'*70+f'\nRan {len(tests)} tests in 0.001s\n\nOK\n').encode()
    return raw,pin,src,f

class R6(unittest.TestCase):
    def setUp(self):
        self.f=prior.Product();self.f.setUp();self.addCleanup(self.f.doCleanups)
        env=patch.dict(os.environ,{'CYBERSEC_FQ09_VFS_MODE':'required'});env.start();self.addCleanup(env.stop)
    def test_product_strict_binding(self):
        real=sqlite3.connect;opened=[]
        def spy(name,*a,**kw):opened.append(name);return real(name,*a,**kw)
        with patch.object(sqlite3,'connect',side_effect=spy):r=review_configured('2')
        self.assertEqual(r['result'],'PASS');self.assertEqual(opened,[':memory:']);self.assertEqual(r['production'],'BLOCKED/NO-GO');self.assertEqual(self.f.before,self.f.db.read_bytes())
        with redirect_stdout(io.StringIO()) as out:self.assertEqual(cli.main(['fq09-review','--contract','2']),0)
        self.assertEqual(json.loads(out.getvalue()),r)
        self.f.obj['head'][1]='0'*64;self.f.save();self.assertEqual(review_configured()['result'],'DENIED')
    def test_authorizer(self):
        with snapshot(self.f.db) as (_,raw,check),memory_connection(raw) as c:
            self.assertEqual(c.execute('PRAGMA integrity_check').fetchall(),[('ok',)])
            for sql in ('DELETE FROM receipts','PRAGMA query_only=OFF','PRAGMA writable_schema=ON',f"ATTACH DATABASE '{self.f.root/'denied.db'}' AS evil",'CREATE TEMP TABLE foo(x)','SELECT load_extension(\'no\')'):
                with self.assertRaises(sqlite3.DatabaseError):c.execute(sql)
            self.assertTrue(c.execute('SELECT identifier FROM receipts').fetchall());self.assertFalse((self.f.root/'denied.db').exists());check()
        self.assertEqual(self.f.before,self.f.db.read_bytes())
    def test_wal_denial_and_diagnostic(self):
        with closing(sqlite3.connect(self.f.db)) as w:
            w.execute('PRAGMA journal_mode=WAL');w.execute('BEGIN IMMEDIATE');w.execute('UPDATE receipts SET digest=?',('0'*64,));wal=Path(str(self.f.db)+'-wal');before=(self.f.db.read_bytes(),wal.read_bytes())
            self.assertEqual(review_configured()['result'],'DENIED')
            with patch.dict(os.environ,{'CYBERSEC_FQ09_VFS_MODE':'diagnostic'}):self.assertEqual(review_configured()['result'],'PASS')
            self.assertEqual(before,(self.f.db.read_bytes(),wal.read_bytes()));w.rollback()
    def test_hot_journal_and_size(self):
        journal=Path(str(self.f.db)+'-journal');journal.write_bytes(b'fake');self.assertEqual(review_configured()['result'],'DENIED');self.assertEqual(journal.read_bytes(),b'fake');journal.unlink()
        with patch('cybersec.fq09_vfs.MAX_BYTES',100):self.assertEqual(review_configured()['result'],'DENIED')
        self.assertEqual(review_configured()['result'],'PASS')
    def test_exclusive_lock(self):
        code="import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('BEGIN EXCLUSIVE'); print('locked',flush=True); sys.stdin.readline(); c.rollback(); c.close()"
        with subprocess.Popen([sys.executable,'-I','-B','-c',code,str(self.f.db)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as p:
            try:
                self.assertEqual(p.stdout.readline().strip(),'locked');self.assertEqual(review_configured()['result'],'DENIED')
            finally:p.stdin.write('\n');p.stdin.flush();p.wait(timeout=10)
            self.assertEqual(p.returncode,0)
        self.assertEqual(review_configured()['result'],'PASS');self.assertEqual(self.f.before,self.f.db.read_bytes())
    def test_transient_path(self):
        from cybersec.fq09 import chain
        original=chain.inspect
        def swap(c):
            result=original(c);saved=self.f.root/'saved';self.f.db.rename(saved);self.f.db.write_bytes(b'other');self.f.db.unlink();saved.rename(self.f.db);return result
        with patch.object(chain,'inspect',side_effect=swap):self.assertEqual(review_configured()['result'],'DENIED')
        self.assertEqual(review_configured()['result'],'PASS')
    def test_historical_strict(self):
        for profile in ('persistent','canonical'):
            path=self.f.root/profile
            if profile=='persistent':credit_ledger.Ledger(path).approve('Тест é Ω','a'*64,1)
            else:concurrent_credit.Ledger(path).approve('Тест é Ω','a'*64,['test_one'])
            before=path.read_bytes();expected=accounting_reporting.render(path,profile=profile)
            self.assertEqual(review(path,profile),accounting_consumer.snapshot(path,profile=profile))
            r=render(path,profile);self.assertEqual(r['json'],expected['json']);self.assertEqual(r['html'],expected['html']);self.assertEqual(r['dashboard'],expected['dashboard'])
            text=''.join(''.join(p.extract_text().splitlines()) for p in PdfReader(io.BytesIO(r['pdf'])).pages);self.assertEqual(json.loads(text),json.loads(expected['json']))
            font=os.environ.get('FQ08_FONT','/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf');pdf,payload=render(path,profile,font=font);self.assertEqual(json.loads(payload),json.loads(expected['json']));self.assertTrue(pdf.startswith(b'%PDF'))
            self.assertEqual(path.read_bytes(),before)
        with redirect_stdout(io.StringIO()) as out:self.assertEqual(cli.main(['fq08-review','--ledger',str(path),'--profile',profile]),0)
        self.assertEqual(json.loads(out.getvalue())['production'],'BLOCKED/NO-GO')
    def test_r5_intake(self):
        src=v5.source((ROOT/'history'/v5.SOURCE).read_bytes());raw=(ROOT/'history/FQ09_Productr5_20261216T205222Z_tmp.H0cfPmdUA6_Evidence.zip').read_bytes();self.assertEqual(v5.sha(raw),PIN5);r=v5.evidence(raw,src);self.assertEqual(r['pass'],33);self.assertEqual(r['classification'],'UBUNTU_ARM64_REPORTED')
        f=v5.contents(raw);f['overall.exit']=b'1\n'
        with self.assertRaises(ValueError):v5.evidence(remanifest(f),src)
    def test_r6_intake_positive(self):
        _,_,src,f=fixture();r=v6.evidence(remanifest(f),src);self.assertEqual(r['pass'],36);self.assertEqual(r['classification'],'LOCAL_OR_OTHER');self.assertEqual(r['host_attestation'],'NOT_ESTABLISHED')
    def test_r6_intake_negatives(self):
        _,_,src,f=fixture();raw=remanifest(f)
        for key,value in [('run_1.exit',b'1\n'),('overall.exit',b'1\n'),('source_manifest.txt',b'bad'),('run_2.stderr',f['run_2.stderr'].replace(b' ... ok',b' ... FAIL',1)),('run_3.stderr',b'\n'.join(f['run_3.stderr'].splitlines()[1:])),('dependencies.txt',b'no crypto'),('unexpected',b'x')]:
            with self.subTest(key=key),self.assertRaises(ValueError):v6.evidence(remanifest({**f,key:value}),src)
        with self.assertRaises(ValueError):v6.evidence(zip_bytes({**v6.contents(raw),'run_1.stderr':b'bad'}),src)
    def test_r6_transport(self):
        s,pin,src,f=fixture();raw=remanifest(f);name='FQ09_Productr6_20261216T000000Z_test_Evidence.zip';a={v6.SOURCE:s,v6.BACKUP:s,name:raw}
        a.update({n+'.sha256':(v6.sha(b)+'  '+n+'\n').encode() for n,b in list(a.items())});self.assertEqual(v6.upload(zip_bytes(a),pin)[0]['pass'],36)
        with self.assertRaises(ValueError):v6.upload(zip_bytes(a),'0'*64)
        a[v6.BACKUP]=b'bad';a[v6.BACKUP+'.sha256']=(v6.sha(b'bad')+'  '+v6.BACKUP+'\n').encode()
        with self.assertRaises(ValueError):v6.upload(zip_bytes(a),pin)
    def test_invalid_mode(self):
        with patch.dict(os.environ,{'CYBERSEC_FQ09_VFS_MODE':'invalid'}):self.assertEqual(review_configured()['result'],'DENIED')
if __name__=='__main__':unittest.main(verbosity=2)
