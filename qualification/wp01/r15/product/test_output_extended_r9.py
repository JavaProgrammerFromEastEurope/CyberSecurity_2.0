"""New output-preflight policy tests beyond reproduced R8 defects."""
from test_output_safety_r9 import *
from test_output_safety_r9 import Paths
class Extended(Paths):
    def confirm_preflight(self,args,protected):
        self.deny(args,protected)
        last=json.loads((ROOT/'collision_observations.jsonl').read_text().splitlines()[-1])
        self.assertIn('Output destination',last['stderr'])
        self.assertFalse(self.db.exists())
    def test_snapshot_output_key_alias(self):
        p=self.home/'synthetic-key.txt';p.write_text('NOT A REAL KEY')
        self.confirm_preflight(['evidence','trust-snapshot-export','--output',str(p),'--signing-key',str(p),'--key-id','fixture'],[p])
    def test_revalidate_output_snapshot_alias(self):
        p=self.home/'snapshot.json';p.write_text('{}')
        self.confirm_preflight(['evidence','revalidate','--evidence-dir',str(self.home/'evidence'),'--trust-snapshot',str(p),'--registry-public-key',str(self.home/'absent'),'--output',str(p)],[p])
    def test_trust_diff_output_input_alias(self):
        p=self.home/'previous.json';p.write_text('{}')
        self.confirm_preflight(['evidence','trust-diff','--previous-snapshot',str(p),'--current-snapshot',str(self.home/'absent'),'--registry-public-key',str(self.home/'absent-key'),'--output',str(p)],[p])
    def test_history_append_output_input_alias(self):
        p=self.home/'report.json';p.write_text(json.dumps({'report_type':'continuous-evidence-revalidation','generated_at':'2026-01-01T00:00:00Z'}))
        self.confirm_preflight(['evidence','history-append','--report',str(p),'--history',str(p)],[p])
    def test_pdf_output_font_alias(self):
        p=self.home/'fake-font.ttf';p.write_text('synthetic sentinel')
        self.confirm_preflight(['report','pdf','--font-path',str(p),'--output',str(p)],[p])
    def test_regular_output_overwrite_compatible(self):
        self.jobs(1);p=self.home/'history.json';p.write_text('old output')
        before=digest(self.db);self.cli('job','history','--output',str(p));self.assertIn('comparisons',json.loads(p.read_bytes()));self.assertEqual(digest(self.db),before)
if __name__=='__main__':
    tests=[name for name in Extended.__dict__ if name.startswith('test_')]
    r=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Extended(name) for name in tests))
    (ROOT/'extended_result.json').write_text(json.dumps({'tests':r.testsRun,'failures':len(r.failures),'errors':len(r.errors),'skipped':len(r.skipped),'success':r.wasSuccessful(),'blocked_events':blocked,'scans':0},indent=2))
    sys.exit(0 if r.wasSuccessful() and not blocked and not r.skipped else 1)
