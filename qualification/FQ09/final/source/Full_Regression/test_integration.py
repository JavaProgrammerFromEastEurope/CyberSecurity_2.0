"""Current installed product, synthetic signed requests, no external targets."""
import ast,copy,dataclasses,os,sqlite3,unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from jsonschema import Draft202012Validator
import test_product as prior
import test_replay
from cybersec import fq09_contract
from cybersec.fq09 import replay,receipts,chain,verifier
from cybersec.fq09_product import review_configured
class Integrated(unittest.TestCase):
    def setUp(self):
        self.f=prior.Product();self.f.setUp();self.addCleanup(self.f.doCleanups)
    def package_args(self,args):
        a=copy.deepcopy(args);t=a['rollback_args']['state_args']['time_args'];t['context']=verifier.Context(**dataclasses.asdict(t['context']));return a
    def test_package_primitive_equivalence(self):
        root=Path(__file__).parent;package=Path(replay.__file__).parent
        modules='authorization binding chain custody domain envelope hardware lifecycle monotonic receipts registry replay rollback signature trusted_time verifier'.split()
        for n in modules:
            with self.subTest(module=n):
                original=ast.parse((root/(n+'.py')).read_text());installed=ast.parse((package/(n+'.py')).read_text())
                for node in ast.walk(installed):
                    if isinstance(node,ast.ImportFrom) and node.module in modules and node.level==1:node.level=0
                self.assertEqual(ast.dump(original),ast.dump(installed))
    def test_signed_chain_all_modes(self):
        a=self.package_args(self.f.args);p=self.f.root/'package-ledger';r=receipts.consume(p,a)
        self.assertEqual(r,receipts.consume(p,a));self.assertEqual(r['production'],'BLOCKED/NO-GO');self.assertEqual(r['protected_storage'],'NOT_ESTABLISHED')
        with closing(sqlite3.connect(p)) as c:head=chain.inspect(c)
        self.assertEqual(head[0],1);self.assertEqual(chain.reconcile(p,head)['anchor'],'NOT_ESTABLISHED')
        with patch.dict(os.environ,{'CYBERSEC_FQ09_LEDGER':str(p)}):
            self.f.obj['head']=list(head);self.f.save();before=p.read_bytes()
            for mode in ('diagnostic','required','kernel-required'):
                with patch.dict(os.environ,{'CYBERSEC_FQ09_VFS_MODE':mode}):
                    v=review_configured('2');self.assertEqual(v['result'],'PASS');self.assertEqual(v['receipt_binding']['receipt_sha256'],r['receipt_sha256']);self.assertEqual(v['independent_trust'],'NOT_ESTABLISHED')
            self.assertEqual(p.read_bytes(),before)
        with self.assertRaises(ValueError):receipts.consume(self.f.root/'forbidden',a,mode='PRODUCTION')
        self.assertFalse((self.f.root/'forbidden').exists())
    def test_denial_across_trust_layers(self):
        paths=[('signature',),('registry_pin',),('rollback_args','checkpoint_pin'),('rollback_args','state_args','expected_key_sha256'),('rollback_args','state_args','time_args','time_signature'),('rollback_args','state_args','time_args','submission','signature'),('rollback_args','state_args','time_args','submission','artifact')]
        for path in paths:
            obj=copy.deepcopy(self.f.obj);v=obj['replay']
            for k in path[:-1]:v=v[k]
            old=v[path[-1]];v[path[-1]]={'hex':'00'*len(bytes.fromhex(old['hex']))} if isinstance(old,dict) else '0'*64
            with self.subTest(path=path):
                previous=self.f.obj;self.f.obj=obj;self.f.save()
                try:
                    with patch.dict(os.environ,{'CYBERSEC_FQ09_VFS_MODE':'required'}):self.assertEqual(review_configured('2')['result'],'DENIED')
                    self.assertEqual(self.f.before,self.f.db.read_bytes())
                finally:self.f.obj=previous;self.f.save()
    def test_unrelated_receipt_and_rollback(self):
        other=test_replay.Tests();other.setUp();a=self.package_args(other.a);p=self.f.root/'other';receipts.consume(p,a)
        with closing(sqlite3.connect(p)) as c:head=chain.inspect(c)
        self.f.obj['head']=list(head);self.f.save();before=p.read_bytes()
        with patch.dict(os.environ,{'CYBERSEC_FQ09_LEDGER':str(p),'CYBERSEC_FQ09_VFS_MODE':'required'}):self.assertEqual(review_configured('2')['result'],'DENIED')
        self.assertEqual(p.read_bytes(),before)
        with self.assertRaises(ValueError):chain.reconcile(p,(head[0], '0'*64))
    def test_cross_version_receipt_contract(self):
        with patch.dict(os.environ,{'CYBERSEC_FQ09_VFS_MODE':'required'}):
            for version in ('legacy','r2','2'):
                result=review_configured(version);self.assertEqual(result['result'],'PASS');Draft202012Validator(fq09_contract.VERSIONS[version][0]).validate(result)
                self.assertEqual('receipt_binding' in result,version!='legacy');self.assertEqual(result['production'],'BLOCKED/NO-GO')
                self.assertFalse(Draft202012Validator(fq09_contract.VERSIONS[version][0]).is_valid({**result,'production':'GO'}))
            self.f.obj['head'][1]='0'*64;self.f.save()
            for version in ('legacy','r2','2'):
                result=review_configured(version);self.assertEqual(result['result'],'DENIED');Draft202012Validator(fq09_contract.VERSIONS[version][1]).validate(result);self.assertNotIn('receipt_binding',result)
if __name__=='__main__':unittest.main(verbosity=2)
