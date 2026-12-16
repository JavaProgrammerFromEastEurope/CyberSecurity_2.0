"""Gate-only regression. Synthetic parser fixtures never constitute host evidence."""
import copy,json,os,unittest,zipfile,io
from pathlib import Path
import fq20 as g
import fq19 as q

def rehash(f):return q.readzip(q.makezip(f))
class FinalGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f=q.source_files() # exact extracted #20 release, not #19 root? q.ROOT is same directory
        cls.b=Path(os.environ['FQ20_BASELINE']).read_bytes();cls.pin=os.environ['FQ20_SOURCE_PIN'];cls.report=g.audit(cls.f,cls.b)
        cls.s=g.pinned(cls.f['history/'+g.REG],g.REG);cls.u=g.pinned(cls.f['history/'+g.UB],g.UB);cls.l=g.pinned(cls.f['history/'+g.LOCAL],g.LOCAL);cls.m=json.loads(cls.s['matrix.json'])
    def fixture(self):
        # Test-only local parser fixture. Never output this as evidence or claim Ubuntu.
        e={'schema.txt':b'FQ09-FINAL-EVIDENCE/1\n','source_pin.txt':(self.pin+'\n').encode(),'source_manifest.txt':self.f['SHA256SUMS.txt'],'baseline_pin.txt':(g.PINS[g.BASE]+'\n').encode(),'overall.exit':b'0\n','audit.json':g.jbytes(self.report),'environment.json':g.jbytes({'system':'Linux','machine':'x86_64','os_id':'test-fixture','python':'test-only','kernel':'test-only','host_attestation':'NOT_ESTABLISHED'})}
        err=''.join(f'{n} (__main__.FinalGate.{n}) ... ok\n' for n in g.TESTS)+f'\n{"-"*70}\nRan {len(g.TESTS)} tests in 0.001s\n\nOK\n'
        for i in (1,2,3):e.update({f'run_{i}/exit':b'0\n',f'run_{i}/stdout':b'',f'run_{i}/stderr':err.encode()})
        return rehash(e)
    def check_prior(self,f):return g.evidence_rows(rehash(f),self.s,self.m,self.b)
    def test_positive(self):
        self.assertEqual(self.report['result'],'STRUCTURAL_PASS');self.assertEqual(self.report['prior_ubuntu'],[{'product':277,'validator':12}]*3);r=g.final_gate(self.fixture(),self.f,self.pin,self.report,False);self.assertEqual(r['qualification'],'LOCAL_ONLY');self.assertEqual(r['tests'],45)
    def test_all_directions(self):
        d=self.report['directions'];self.assertEqual([x['id'] for x in d],list(range(1,21)));self.assertEqual(sum(x['prior_test_executions'] for x in d),867);self.assertTrue(all(x['suite_ids'] for x in d[:19]));self.assertEqual(d[-1]['offline_status'],'FINAL_GATE_CANDIDATE')
    def test_history_and_negative(self):
        h=self.report['history'];self.assertEqual((h['chain_count'],h['additional_zip_count'],h['additional_standard_manifest_count']),(26,84,82));self.assertEqual(self.report['prior_local_negative']['counts'],{'PASS':843,'ERROR':24});self.assertEqual(self.report['r7_launch_errors_verified'],3)
    def test_accounting_drift(self):
        for k in g.COUNTS:
            bad=dict(g.COUNTS);bad[k]+=1
            with self.assertRaises(ValueError):g.validate_accounting(bad)
    def test_archive_pin_tampering(self):
        for name in (g.BASE,g.REG,g.UB,g.LOCAL):
            raw=self.b if name==g.BASE else self.f['history/'+name]
            with self.assertRaises(ValueError):g.pinned(raw+b'x',name)
    def test_evidence_extra_member(self):
        f=dict(self.u);f['unexpected.txt']=b'extra'
        with self.assertRaises(ValueError):self.check_prior(f)
    def test_evidence_false_summary(self):
        f=dict(self.u);rows=json.loads(f['run_2/results.json']);rows[0]['tests'][next(iter(rows[0]['tests']))]='FAIL';f['run_2/results.json']=g.jbytes(rows)
        with self.assertRaises(ValueError):self.check_prior(f)
    def test_evidence_missing_test(self):
        f=dict(self.u);k='run_1/01-inventory.stderr';f[k]=b'\n'.join(f[k].split(b'\n')[1:])
        with self.assertRaises(ValueError):self.check_prior(f)
    def test_evidence_nonzero_exit(self):
        f=dict(self.u);f['run_3/18-r9.exit']=b'1\n'
        with self.assertRaises(ValueError):self.check_prior(f)
    def test_local_evidence_not_ubuntu(self):
        with self.assertRaises(ValueError):g.evidence_rows(self.l,self.s,self.m,self.b)
    def test_manifest_duplicate(self):
        f=dict(self.u);f['SHA256SUMS.txt']+=f['SHA256SUMS.txt'].splitlines()[0]+b'\n'
        with self.assertRaises(ValueError):q.manifest(f)
    def test_final_gate_missing_run(self):
        e=self.fixture();del e['run_3/stderr']
        with self.assertRaises((ValueError,KeyError)):g.final_gate(rehash(e),self.f,self.pin,self.report,False)
    def test_final_gate_rehashed_failure(self):
        e=self.fixture();e['run_2/stderr']=e['run_2/stderr'].replace(b' ... ok',b' ... FAIL',1)
        with self.assertRaises(ValueError):g.final_gate(rehash(e),self.f,self.pin,self.report,False)
    def test_final_gate_wrong_host(self):
        with self.assertRaises(ValueError):g.final_gate(self.fixture(),self.f,self.pin,self.report,True)
    def test_no_production_credit(self):
        e=self.fixture();r=g.final_gate(e,self.f,self.pin,self.report,False);self.assertEqual(r['production'],'BLOCKED/NO-GO');self.assertEqual(r['credit'],'MANUAL_ACCEPTANCE_REQUIRED');self.assertEqual(r['fq09_percent'],95);self.assertEqual(r['host_attestation'],'NOT_ESTABLISHED');self.assertEqual(r['fq10'],'NOT_OPENED');bad=copy.deepcopy(self.report);bad['production']='GO';e['audit.json']=g.jbytes(bad)
        with self.assertRaises(ValueError):g.final_gate(rehash(e),self.f,self.pin,self.report,False)
if __name__=='__main__':unittest.main(verbosity=2)
