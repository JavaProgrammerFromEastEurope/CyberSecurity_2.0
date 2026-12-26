"""Regression for static offline output collisions; all files are disposable."""
from test_contracts_r9 import *
from test_contracts_r9 import Contracts as Fixtures
class Paths(Fixtures):
    # Inherit helpers, not earlier test methods.
    def deny(self,args,protected):
        before={str(p):digest(p) for p in protected}
        # Record both return and integrity even if command erroneously succeeds.
        out,err=io.StringIO(),io.StringIO()
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            try:rc=cli.main(args)
            except SystemExit as exc:rc=exc.code
        after={str(p):digest(p) if p.is_file() else None for p in protected}
        observation={'case':self._testMethodName,'exit':rc,'unchanged':before==after,'before':before,'after':after,'stderr':err.getvalue()}
        with (ROOT/'collision_observations.jsonl').open('a') as f:f.write(json.dumps(observation)+'\n')
        self.assertEqual((rc,before==after),(2,True),observation)
    def test_html_database_destination(self):
        self.jobs(1);self.deny(['report','html','--output',str(self.db)],[self.db])
    def test_pdf_database_destination(self):
        self.jobs(1);self.deny(['report','pdf','--output',str(self.db)],[self.db])
        self.assertFalse(pathlib.Path(str(self.db)+'.manifest.json').exists())
    def test_pdf_manifest_symlink(self):
        self.jobs(1);p=self.home/'out.pdf';m=pathlib.Path(str(p)+'.manifest.json');m.symlink_to(self.db)
        self.deny(['report','pdf','--output',str(p)],[self.db]);self.assertTrue(m.is_symlink());self.assertFalse(p.exists())
    def test_history_database_hardlink(self):
        self.jobs(1);p=self.home/'alias';os.link(self.db,p);self.deny(['job','history','--output',str(p)],[self.db,p])
    def test_artifact_show_database(self):
        self.jobs(1);self.send_fixture(1,[item('fixture')]);self.deny(['artifact','show','1','--output',str(self.db)],[self.db])
    def test_comparison_denied_before_persistence(self):
        self.jobs(2);self.send_fixture(1,[]);self.send_fixture(2,[]);p=self.home/'alias';os.link(self.db,p)
        self.deny(['job','compare','--before','1','--after','2','--output',str(p)],[self.db,p])
        self.assertEqual(self.sql('SELECT count(*) FROM comparison_history'),[(0,)])
    def test_history_export_input_alias(self):
        report=self.home/'report.json';history=self.home/'history.jsonl';report.write_text(json.dumps({'report_type':'continuous-evidence-revalidation','generated_at':'2026-01-01T00:00:00Z'}))
        self.cli('evidence','history-append','--report',str(report),'--history',str(history))
        self.deny(['evidence','history-export','--history',str(history),'--output',str(history)],[history])
    def test_history_html_sidecar_denial(self):
        self.jobs(1);p=pathlib.Path(str(self.db)+'-wal')
        self.cli('report','history-html','--output',str(p),rc=2);self.assertFalse(p.exists())
    def test_fresh_home_output_collision_before_state(self):
        self.cli('job','analytics','--output',str(self.db),rc=2);self.assertFalse(self.db.exists())
    def test_nonfixture_parent_file_denial(self):
        p=self.home/'blocked';p.write_text('sentinel')
        self.deny(['report','html','--output',str(p/'out.html')],[p]);self.assertFalse(self.db.exists())
if __name__=='__main__':
    tests=[name for name in Paths.__dict__ if name.startswith('test_')]
    r=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Paths(name) for name in tests))
    (ROOT/'collision_result.json').write_text(json.dumps({'tests':r.testsRun,'failures':len(r.failures),'errors':len(r.errors),'skipped':len(r.skipped),'success':r.wasSuccessful(),'blocked_events':blocked,'scans':0},indent=2))
    sys.exit(0 if r.wasSuccessful() and not blocked and not r.skipped else 1)
