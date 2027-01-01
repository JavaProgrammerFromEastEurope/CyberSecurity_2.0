"""R8 ABI tests and only the four unresolved real kernel tests from R7."""
import ctypes, json, os, struct, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
import test_product_r7 as prior
import verify_r7 as v7
import verify_r8 as v8
from test_product_r6 import remanifest
from cybersec import fq09_landlock_worker as worker
ROOT=Path(__file__).parent
PIN7='c43f0320c3728df69aab1732c5100543be85f7d6e8c2435b3e29ba27c99df367'
EV7='99d107e1a4735cda8501fd52aa365fae1771e31e8e6ae1c49b679be9df02d540'

class R8(unittest.TestCase):
    def kernel(self,name):
        case=prior.R7(name)
        result=unittest.TestResult()
        case.run(result)
        if result.errors: raise RuntimeError(result.errors[0][1])
        if result.failures: self.fail(result.failures[0][1])
        self.assertEqual((result.testsRun,result.skipped,result.expectedFailures,result.unexpectedSuccesses),(1,[],[],[]))
    def test_kernel_policy_enforcement(self): self.kernel('test_kernel_policy_enforcement')
    def test_kernel_wal_product(self): self.kernel('test_kernel_wal_product')
    def test_kernel_historical_wal(self): self.kernel('test_kernel_historical_wal')
    def test_kernel_wal_concurrent_processes(self): self.kernel('test_kernel_wal_concurrent_processes')
    def test_uapi_native_layout(self):
        with tempfile.TemporaryDirectory() as d:
            exe=Path(d)/'probe'
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror',str(ROOT/'landlock_abi_probe.c'),'-o',str(exe)],check=True,capture_output=True,timeout=30)
            actual=subprocess.check_output([str(exe)],timeout=5).strip().decode()
        raw=worker.path_beneath_bytes(0x0123456789abcdef,-1234567)
        self.assertEqual(len(raw),12); self.assertEqual(raw.hex(),actual)
        self.assertEqual(int.from_bytes(raw[:8],sys.byteorder),0x0123456789abcdef)
        self.assertEqual(int.from_bytes(raw[8:],sys.byteorder,signed=True),-1234567)
        self.assertEqual(ctypes.sizeof(worker.Ruleset),8); self.assertEqual(worker.Ruleset.handled_access_fs.offset,0)
        self.assertEqual(bytes(worker.path_beneath_buffer(0x0123456789abcdef,-1234567)),raw)
        for args in [(-1,1),(2**64,1),(4,2**31),(4,-2**31-1)]:
            with self.assertRaises(struct.error):worker.path_beneath_bytes(*args)
    def test_strict_worker_import(self):
        p=subprocess.run([sys.executable,'-I','-B','-W','error::ResourceWarning','-W','error::DeprecationWarning','-c','import runpy,sys; runpy.run_path(sys.argv[1])',worker.__file__],capture_output=True,timeout=10)
        self.assertEqual((p.returncode,p.stdout,p.stderr),(0,b'',b''))
    def test_syscall_buffer_and_masks(self):
        # Mock syscall boundary only; no kernel enforcement credit.
        for version in (3,5,11):
            calls=[]
            def fake(n,*a):
                if n==444:
                    self.assertEqual(a[1].value,8);self.assertEqual(int.from_bytes(ctypes.string_at(a[0],8),sys.byteorder),(1<<(16 if version>=5 else 15))-1);calls.append('create');return 123
                if n==445:
                    self.assertEqual((a[0].value,a[1].value,a[3].value),(123,1,0));calls.append(ctypes.string_at(a[2],12));return 0
                self.assertEqual((n,a[0].value,a[1].value),(446,123,0));calls.append('restrict');return 0
            with patch.object(worker,'abi',return_value=version),patch.object(worker,'syscall',side_effect=fake),patch.object(worker,'LIB',SimpleNamespace(prctl=lambda op,*args: int(op==39))),patch.object(worker.os,'close') as close:
                self.assertEqual(worker.restrict([17,18,19]),version);close.assert_called_once_with(123)
            self.assertEqual(calls,['create',*[struct.pack('=Qi',4,f) for f in (17,18,19)],'restrict'])
    def test_negative_r7_evidence_preserved(self):
        raw=(ROOT/'history'/v7.SOURCE).read_bytes();src=v7.source(raw,PIN7)
        ev=(ROOT/'history/FQ09_Productr7_20261216T211321Z_tmp.zUnJr0qG3n_Evidence.zip').read_bytes();self.assertEqual(v7.sha(ev),EV7)
        f=v7.contents(ev);self.assertEqual(len(v7.manifest(f)[1]),15);self.assertEqual(f['source_manifest.txt'],src[0]);self.assertEqual(f['overall.exit'],b'1\n')
        for i in (1,2,3):
            self.assertEqual(f[f'run_{i}.exit'],b'1\n');self.assertIn(b'DeprecationWarning',f[f'run_{i}.stderr']);self.assertIn(b'_pack_',f[f'run_{i}.stderr'])
        with self.assertRaises(ValueError):v7.evidence(ev,src)
    def test_r8_intake(self):
        # Synthetic parser fixtures, not Ubuntu Evidence.
        raw=remanifest({'test_product_r8.py':Path(__file__).read_bytes()});src=v8.source(raw,v8.sha(raw));m,tests,entries=src
        f={'source_manifest.txt':m,'source_check.txt':''.join(f'./{n}: OK\n' for n in entries).encode(),'schema.txt':b'FQ09-PRODUCT/2-R8\n','overall.exit':b'0\n','environment.txt':b'Linux synthetic test fixture\nPython 3.13\n','dependencies.txt':b'Ed25519 preflight PASS\nR8 strict snapshot capability: sqlite3.deserialize=True\nLandlock ABI: 3\nR8 path ABI: size=12 access=0 fd=8\n'}
        for i in (1,2,3):
            f[f'run_{i}.exit']=b'0\n';f[f'run_{i}.stdout']=b'';f[f'run_{i}.stderr']=(''.join(f'{t} (__main__.R8.{t}) ... ok\n' for t in sorted(tests))+'\n'+'-'*70+f'\nRan {len(tests)} tests in 0.001s\n\nOK\n').encode()
        self.assertEqual(v8.evidence(remanifest(dict(f)),src)['classification'],'LOCAL_OR_OTHER')
        for key,value in [('dependencies.txt',f['dependencies.txt'].replace(b'size=12',b'size=16')),('dependencies.txt',f['dependencies.txt'].replace(b'ABI: 3',b'ABI: 2')),('run_1.stderr',f['run_1.stderr'].replace(b' ... ok',b' ... ERROR',1)),('overall.exit',b'1\n')]:
            with self.subTest(key=key),self.assertRaises(ValueError):v8.evidence(remanifest({**f,key:value}),src)
if __name__=='__main__':unittest.main(verbosity=2)
