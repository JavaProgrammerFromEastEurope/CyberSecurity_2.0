"""Targeted R7 qualification. Missing kernel capability is ERROR, not PASS/skip."""
import errno, hashlib, io, json, os, sqlite3, subprocess, sys, unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest.mock import patch
import test_product as prior
import verify_r6 as v6
import verify_r7 as v7
from test_product_r6 import remanifest
from concurrent.futures import ThreadPoolExecutor
from cybersec import cli
from cybersec.fq09_product import review_configured
from cybersec.fq09_vfs import snapshot, memory_connection
from cybersec.fq09_paths import parent, entry
from cybersec import fq09_landlock_worker as worker
from cybersec.fq08_review import review
from cybersec.fq08_historical import credit_ledger, accounting_consumer
ROOT=Path(__file__).parent
PIN6='896c07783e4211c20e4a200b83072569806d29d3267d1b6f6ab15dd81dcec21b'
EV6='7cda05df2ecdc3d1808370f1b77f2443f5248b0552059dd8b4c3f1fe645c0ef5'

def kernel_required():
    n=worker.abi()
    if n<3:raise OSError(errno.ENOTSUP,'Landlock ABI 3 required')
    return n

class R7(unittest.TestCase):
    def setUp(self):
        self.f=prior.Product();self.f.setUp();self.addCleanup(self.f.doCleanups)
        env=patch.dict(os.environ,{'CYBERSEC_FQ09_VFS_MODE':'kernel-required'});env.start();self.addCleanup(env.stop)
    def wal(self,path):
        w=sqlite3.connect(path);self.addCleanup(w.close)
        self.assertEqual(w.execute('PRAGMA journal_mode=WAL').fetchone(),('wal',))
        w.execute('PRAGMA wal_autocheckpoint=0');w.execute('BEGIN IMMEDIATE')
        return w
    def identities(self,p,d):return [entry(d,p.name+s) for s in ('','-wal','-shm')]
    def test_rollback_compatibility(self):
        r=review_configured('2');self.assertEqual(r['result'],'PASS');self.assertEqual(r['production'],'BLOCKED/NO-GO');self.assertEqual(self.f.before,self.f.db.read_bytes())
    def test_required_legacy_and_worker_failure(self):
        self.wal(self.f.db)
        with patch.dict(os.environ,{'CYBERSEC_FQ09_VFS_MODE':'required'}):self.assertEqual(review_configured()['result'],'DENIED')
        # Force failure, verify no fallback; not a claim about kernel support.
        with patch('cybersec.fq09_vfs.subprocess.run',return_value=subprocess.CompletedProcess([],1,b'',b'denied')):
            self.assertEqual(review_configured()['result'],'DENIED')
        try:kernel_required()
        except OSError:self.assertEqual(review_configured()['result'],'DENIED')
    def test_sidecar_substitution_and_missing(self):
        self.wal(self.f.db);p=self.f.db;wal=Path(str(p)+'-wal');saved=self.f.root/'saved-wal'
        wal.rename(saved)
        try:
            self.assertEqual(review_configured()['result'],'DENIED');self.assertFalse(wal.exists())
            wal.symlink_to(saved);self.assertEqual(review_configured()['result'],'DENIED');wal.unlink()
            os.link(saved,wal);self.assertEqual(review_configured()['result'],'DENIED');wal.unlink()
            os.mkfifo(wal);self.assertEqual(review_configured()['result'],'DENIED');wal.unlink()
        finally:
            if os.path.lexists(wal):wal.unlink()
            saved.rename(wal)
    def test_pin_mismatch(self):
        self.wal(self.f.db)
        with parent(self.f.db) as (p,d):
            ids=self.identities(p,d);ids[1]=(0,0)
            with self.assertRaises(ValueError):worker.wal_snapshot(d,p.name,ids)
    def test_snapshot_algorithm_without_kernel_credit(self):
        w=self.wal(self.f.db);w.execute('UPDATE receipts SET digest=?',('0'*64,));w.rollback()
        # Exercise backup/normalization independently, with test-only injection.
        # Runtime write-denial self-test is not bypassed in production. Simulate
        # denial only for the explicit O_WRONLY probes here, not SQLite itself.
        real=os.open
        def test_open(name,flags,*a,**kw):
            if flags&os.O_ACCMODE==os.O_WRONLY:raise PermissionError(errno.EACCES,'test fixture')
            return real(name,flags,*a,**kw)
        with parent(self.f.db) as (p,d),patch.object(worker,'restrict',return_value=3),patch.object(worker.os,'open',side_effect=test_open):
            raw=worker.wal_snapshot(d,p.name,self.identities(p,d))
        with memory_connection(raw) as c:
            self.assertEqual(c.execute('PRAGMA integrity_check').fetchall(),[('ok',)])
            self.assertTrue(c.execute('SELECT identifier FROM receipts').fetchall())
            with self.assertRaises(sqlite3.DatabaseError):c.execute('DELETE FROM receipts')
    def test_kernel_policy_enforcement(self):
        kernel_required()
        self.wal(self.f.db);outside=self.f.root/'outside';outside.write_bytes(b'outside')
        code='''import sys,os,errno\nfrom contextlib import ExitStack\nsys.path.insert(0,sys.argv[1])\nimport fq09_landlock_worker as w\nd=int(sys.argv[2]);names=['ledger','ledger-wal','ledger-shm'];ids=[w.inode(os.stat(n,dir_fd=d,follow_symlinks=False)) for n in names]\nwith ExitStack() as s:w.restrict(w.pin(d,names,ids,s))\ndef denied(fn):\n try:r=fn()\n except OSError as e:\n  if e.errno not in (errno.EACCES,errno.EPERM):raise\n else:\n  if isinstance(r,int):os.close(r)\n  raise ValueError('policy allowed forbidden access')\nfor n in names:\n f=os.open(n,os.O_RDONLY,dir_fd=d);os.close(f)\n denied(lambda:os.open(n,os.O_WRONLY,dir_fd=d))\n denied(lambda:os.open(n,os.O_RDWR,dir_fd=d))\n denied(lambda:os.truncate('/proc/self/fd/%d/%s'%(d,n),0))\ndenied(lambda:os.open('outside',os.O_RDONLY,dir_fd=d))\ndenied(lambda:os.open('created',os.O_CREAT|os.O_WRONLY,0o600,dir_fd=d))\ndenied(lambda:os.unlink('outside',dir_fd=d))\ndenied(lambda:os.rename('outside','renamed',src_dir_fd=d,dst_dir_fd=d))\n'''
        with parent(self.f.db) as (_,d):
            proc=subprocess.run([sys.executable,'-I','-B','-c',code,str(Path(worker.__file__).parent),str(d)],pass_fds=(d,),capture_output=True,timeout=10)
        self.assertEqual(proc.returncode,0,proc.stderr.decode());self.assertEqual(outside.read_bytes(),b'outside');self.assertFalse((self.f.root/'created').exists())
    def test_kernel_wal_product(self):
        kernel_required();w=self.wal(self.f.db)
        # Force actual committed WAL frame (not just empty sidecars).
        w.execute('CREATE TABLE r7_committed(x)');w.execute('INSERT INTO r7_committed VALUES (42)');w.commit()
        w.execute('BEGIN IMMEDIATE');w.execute('UPDATE receipts SET digest=?',('0'*64,));w.execute('UPDATE r7_committed SET x=99')
        wal=Path(str(self.f.db)+'-wal');before=(self.f.db.read_bytes(),wal.read_bytes())
        with snapshot(self.f.db) as (_,raw,check),memory_connection(raw) as c:
            self.assertEqual(c.execute('SELECT x FROM r7_committed').fetchone(),(42,));check()
        r=review_configured('2');self.assertEqual(r['result'],'PASS');self.assertEqual(r['production'],'BLOCKED/NO-GO');self.assertEqual(before,(self.f.db.read_bytes(),wal.read_bytes()))
        with redirect_stdout(io.StringIO()) as out:self.assertEqual(cli.main(['fq09-review','--contract','2']),0)
        self.assertEqual(json.loads(out.getvalue()),r)
        w.commit();self.assertEqual(review_configured()['result'],'DENIED')
    def test_kernel_historical_wal(self):
        kernel_required();p=self.f.root/'historical';credit_ledger.Ledger(p).approve('r7','a'*64,1)
        w=self.wal(p);w.execute('CREATE TABLE marker(x)');w.commit();w.execute('BEGIN IMMEDIATE')
        before=(p.read_bytes(),Path(str(p)+'-wal').read_bytes())
        with patch.dict(os.environ,{'CYBERSEC_FQ09_VFS_MODE':'diagnostic'}):expected=accounting_consumer.snapshot(p,profile='persistent')
        self.assertEqual(review(p,'persistent'),expected);self.assertEqual(before,(p.read_bytes(),Path(str(p)+'-wal').read_bytes()))
    def test_kernel_wal_concurrent_processes(self):
        kernel_required();w=self.wal(self.f.db)
        w.execute('CREATE TABLE committed_marker(x)');w.execute('INSERT INTO committed_marker VALUES (1)');w.commit()
        w.execute('BEGIN IMMEDIATE');w.execute('UPDATE receipts SET digest=?',('0'*64,))
        wal=Path(str(self.f.db)+'-wal');before=(self.f.db.read_bytes(),wal.read_bytes())
        def read(_):
            proc=subprocess.run([sys.executable,'-B','-c',"import json;from cybersec.fq09_product import review_configured;print(json.dumps(review_configured('2')))"],capture_output=True,timeout=20)
            if proc.returncode:raise ValueError(proc.stderr.decode())
            return json.loads(proc.stdout)
        with ThreadPoolExecutor(max_workers=4) as pool:rows=list(pool.map(read,range(8)))
        self.assertTrue(all(r['result']=='PASS' and r['production']=='BLOCKED/NO-GO' for r in rows))
        self.assertEqual(before,(self.f.db.read_bytes(),wal.read_bytes()))
    def test_r7_intake_kernel_gate(self):
        # Synthetic parser fixtures, not real qualification evidence.
        source=remanifest({'test_product_r7.py':Path(__file__).read_bytes()});src=v7.source(source,v7.sha(source));m,tests,entries=src
        f={'source_manifest.txt':m,'source_check.txt':''.join(f'./{n}: OK\n' for n in entries).encode(),'schema.txt':b'FQ09-PRODUCT/2-R7\n','overall.exit':b'0\n','environment.txt':b'Linux synthetic test fixture\nPython 3.13\n','dependencies.txt':b'Ed25519 preflight PASS\nR7 strict snapshot capability: sqlite3.deserialize=True\nLandlock ABI: 3\n'}
        for i in (1,2,3):
            f[f'run_{i}.exit']=b'0\n';f[f'run_{i}.stdout']=b''
            f[f'run_{i}.stderr']=(''.join(f'{t} (__main__.R7.{t}) ... ok\n' for t in sorted(tests))+'\n'+'-'*70+f'\nRan {len(tests)} tests in 0.001s\n\nOK\n').encode()
        self.assertEqual(v7.evidence(remanifest(dict(f)),src)['classification'],'LOCAL_OR_OTHER')
        for key,value in [('dependencies.txt',f['dependencies.txt'].replace(b'ABI: 3',b'ABI: 2')),('dependencies.txt',f['dependencies.txt'].replace(b'ABI: 3',b'unavailable: 38')),('run_1.stderr',f['run_1.stderr'].replace(b' ... ok',b' ... ERROR',1)),('overall.exit',b'1\n')]:
            with self.subTest(key=key),self.assertRaises(ValueError):v7.evidence(remanifest({**f,key:value}),src)
    def test_r6_evidence_pin(self):
        raw=(ROOT/'history'/v6.SOURCE).read_bytes();src=v6.source(raw,PIN6)
        ev=(ROOT/'history/FQ09_Productr6_20261216T210426Z_tmp.pYS0V8Odb4_Evidence.zip').read_bytes()
        self.assertEqual(v6.sha(ev),EV6);self.assertEqual(v6.evidence(ev,src)['pass'],36)
if __name__=='__main__':unittest.main(verbosity=2)
