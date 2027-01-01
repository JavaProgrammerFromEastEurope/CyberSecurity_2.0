"""New offline history concurrency/identity and configuration contracts.
No scans, no delivery, no network/exec; seccomp installed by fixture.
"""
from test_contracts_r9 import *
from cybersec import revalidation_history as h, production_admission as pa
from cybersec.notifications import check_delivery_config
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch
import fcntl, stat, time, signal

class R15Contracts(Contracts):
    def setUp(self):
        super().setUp()
        self.report=self.home/'report.json';self.hist=self.home/'history.jsonl'
        self.report.write_text(json.dumps({'report_type':'continuous-evidence-revalidation','generated_at':'2026-01-01T00:00:00Z','fixture':'R15'}))
        self.addCleanup(self.reset_env)
        self.reset_env()
    @staticmethod
    def reset_env():
        for k in ('CYBERSEC_EXECUTION_MODE','CYBERSEC_RUNTIME_MODE','CYBERSEC_WEBHOOK_URL','CYBERSEC_WEBHOOK_ALLOWED_HOSTS'):
            os.environ.pop(k,None)
    def append(self):return h.append_report(self.hist,self.report)
    def check_chain(self,n):
        r=h.verify_history_file(self.hist);self.assertTrue(r['valid'],r);self.assertEqual(r['entries_checked'],n)
        self.assertFalse(list(self.home.rglob('*.tmp')));self.assertFalse(self.db.parent.exists())
    def readonly_cli(self,*args,rc=0):
        before=tree(self.home);n=len(audit_events)
        d=json.loads(self.cli(*args,rc=rc));self.assertEqual(tree(self.home),before);self.assertEqual(audit_events[n:],[]);self.assertFalse(self.db.parent.exists());return d
    def test_concurrent_threads_no_lost_updates(self):
        n=8;bar=Barrier(n,timeout=5)
        def one(_):bar.wait();return self.append()['sequence']
        with ThreadPoolExecutor(max_workers=n) as pool:
            got=list(pool.map(one,range(n)))
        self.assertEqual(sorted(got),list(range(1,n+1)));self.check_chain(n)
    def test_concurrent_fork_processes(self):
        # Children inherit seccomp denial; no subprocess exec, no networking.
        n=4;children=[];status=[]
        try:
            for _ in range(n):
                pid=os.fork()
                if pid==0:
                    try:self.append()
                    except BaseException:os._exit(1)
                    os._exit(0)
                children.append(pid)
            deadline=time.monotonic()+10
            while children and time.monotonic()<deadline:
                for pid in children[:]:
                    got,st=os.waitpid(pid,os.WNOHANG)
                    if got:children.remove(pid);status.append(os.waitstatus_to_exitcode(st))
                if children:time.sleep(.01)
            self.assertFalse(children,'children timed out')
        finally:
            for pid in children:
                try:os.kill(pid,signal.SIGKILL)
                except ProcessLookupError:pass
                os.waitpid(pid,0)
        self.assertEqual(status,[0]*n);self.check_chain(n)
    def test_lock_timeout_no_mutation(self):
        self.append();before=tree(self.home)
        fd=os.open(self.home,os.O_RDONLY|os.O_DIRECTORY)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with patch.object(h,'LOCK_TIMEOUT',.05,create=True),self.assertRaises(TimeoutError):self.append()
        finally:os.close(fd)
        self.assertEqual(tree(self.home),before);self.check_chain(1)
    def test_lock_release_after_failure(self):
        self.hist.write_text('{}\n')
        with self.assertRaises(ValueError):self.append()
        self.hist.unlink();self.append();self.check_chain(1)
    def test_nested_parent_create_only_after_validation(self):
        self.hist=self.home/'nested'/'more'/'history.jsonl';self.report.write_text('{}')
        with self.assertRaises(ValueError):self.append()
        self.assertFalse((self.home/'nested').exists())
        self.report.write_text('{"report_type":"continuous-evidence-revalidation","generated_at":"x"}')
        self.append();self.check_chain(1)
    def test_history_parent_symlink_denied(self):
        d=self.home/'real';d.mkdir();alias=self.home/'alias';alias.symlink_to(d,target_is_directory=True)
        self.hist=alias/'history.jsonl'
        with self.assertRaises((ValueError,OSError)):self.append()
        self.assertFalse((d/'history.jsonl').exists())
    def test_report_parent_symlink_denied(self):
        d=self.home/'real';d.mkdir();p=d/'report.json';p.write_bytes(self.report.read_bytes());alias=self.home/'alias';alias.symlink_to(d,target_is_directory=True)
        self.report=alias/'report.json'
        with self.assertRaises((ValueError,OSError)):self.append()
        self.assertFalse(self.hist.exists())
    def test_history_hardlink_input_denied(self):
        self.append();p=self.home/'alias';os.link(self.hist,p)
        r=h.verify_history_file(p);self.assertFalse(r['valid'])
    def test_library_protected_db_denial(self):
        self.db.parent.mkdir();self.db.write_text('protected');self.hist=self.db
        with self.assertRaises(ValueError):self.append()
        self.assertEqual(self.db.read_text(),'protected')
    def test_library_protected_journal_denial(self):
        self.db.parent.mkdir();p=pathlib.Path(str(self.db)+'-wal');p.write_text('protected');self.hist=p
        with self.assertRaises(ValueError):self.append()
        self.assertEqual(p.read_text(),'protected')
    def test_export_library_protected_db_denial(self):
        self.append();self.db.parent.mkdir();self.db.write_text('protected')
        with self.assertRaises(ValueError):h.export_audit_package(self.hist,self.db)
        self.assertEqual(self.db.read_text(),'protected')
    def test_export_parent_symlink_denied(self):
        self.append();d=self.home/'real';d.mkdir();a=self.home/'alias';a.symlink_to(d,target_is_directory=True)
        with self.assertRaises((ValueError,OSError)):h.export_audit_package(self.hist,a/'package.json')
        self.assertFalse((d/'package.json').exists())
    def test_readonly_package_parent_symlink_denied(self):
        self.append();d=self.home/'real';d.mkdir();p=d/'package.json';h.export_audit_package(self.hist,p);a=self.home/'alias';a.symlink_to(d,target_is_directory=True)
        self.assertFalse(h.verify_audit_package(a/'package.json')['valid'])
    def test_explicit_parent_traversal_denied(self):
        (self.home/'child').mkdir();self.hist=self.home/'child'/'..'/'history.jsonl'
        with self.assertRaises(ValueError):self.append()
        self.assertFalse((self.home/'history.jsonl').exists())
    def test_file_and_directory_fsync(self):
        seen=[];real=os.fsync
        def fs(fd):seen.append(stat.S_IFMT(os.fstat(fd).st_mode));return real(fd)
        with patch.object(h.os,'fsync',side_effect=fs):self.append()
        self.assertEqual(seen,[stat.S_IFREG,stat.S_IFDIR]);self.check_chain(1)
    def test_post_rename_sync_failure_is_uncertain(self):
        real=os.fsync
        def fs(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):raise OSError('synthetic directory sync failure')
            return real(fd)
        with patch.object(h.os,'fsync',side_effect=fs),self.assertRaisesRegex(RuntimeError,'inspect before retry'):self.append()
        self.check_chain(1)
    def test_destination_replaced_before_commit(self):
        self.append();real=os.fsync;intervened=[]
        def fs(fd):
            r=real(fd)
            if stat.S_ISREG(os.fstat(fd).st_mode) and not intervened:
                intervened.append(1);alternate=self.home/'intervention';alternate.write_text('external change');os.replace(alternate,self.hist)
            return r
        with patch.object(h.os,'fsync',side_effect=fs),self.assertRaises(ValueError):self.append()
        self.assertEqual(self.hist.read_text(),'external change');self.assertFalse(list(self.home.glob('*.tmp')))
    def test_parent_replaced_before_commit(self):
        folder=self.home/'dir';folder.mkdir();self.hist=folder/'history.jsonl';self.append();before=self.hist.read_bytes();moved=self.home/'moved';real=os.fsync;intervened=[]
        def fs(fd):
            r=real(fd)
            if stat.S_ISREG(os.fstat(fd).st_mode) and not intervened:
                intervened.append(1);folder.rename(moved);folder.mkdir()
            return r
        with patch.object(h.os,'fsync',side_effect=fs),self.assertRaises(ValueError):self.append()
        self.assertFalse(self.hist.exists());self.assertEqual((moved/self.hist.name).read_bytes(),before);self.assertFalse(list(moved.glob('*.tmp')))
    def test_partial_write_loop(self):
        real=os.write
        def write(fd,b):return real(fd,b[:max(1,len(b)//2)])
        with patch.object(h.os,'write',side_effect=write):self.append()
        self.check_chain(1)
    def test_failed_file_sync_leaves_prior_chain(self):
        self.append();before=self.hist.read_bytes()
        with patch.object(h.os,'fsync',side_effect=OSError('synthetic file sync failure')),self.assertRaises((ValueError,OSError)):self.append()
        self.assertEqual(self.hist.read_bytes(),before);self.check_chain(1)
    def test_cli_nested_append_export_verify_no_db(self):
        p=self.home/'new'/'package.json'
        r=json.loads(self.cli('evidence','history-append','--report',str(self.report),'--history',str(self.hist)));self.assertEqual(r['sequence'],1)
        r=json.loads(self.cli('evidence','history-export','--history',str(self.hist),'--output',str(p)));self.assertTrue(r['exported'])
        self.assertTrue(self.readonly_cli('evidence','history-package-verify',str(p))['valid'])
    def test_config_modes_default(self):
        self.assertFalse(pa.production_requested());pa.require_production_admission(action='offline fixture')
    def test_config_prod_alias_execution(self):
        os.environ['CYBERSEC_EXECUTION_MODE']=' PrOd ';self.assertTrue(pa.production_requested())
        with self.assertRaises(pa.ProductionAdmissionDenied):pa.require_production_admission(action='offline fixture')
    def test_config_prod_alias_runtime(self):
        os.environ['CYBERSEC_RUNTIME_MODE']='PROD'
        with self.assertRaises(pa.ProductionAdmissionDenied):pa.require_production_admission(action='offline fixture')
    def test_config_mode_conflict(self):
        for name,other in (('CYBERSEC_EXECUTION_MODE','CYBERSEC_RUNTIME_MODE'),('CYBERSEC_RUNTIME_MODE','CYBERSEC_EXECUTION_MODE')):
            os.environ[name]='production';os.environ[other]='lab'
            with self.assertRaises(pa.ProductionAdmissionDenied):pa.require_production_admission(action='offline fixture')
    def test_config_unknown_mode_denied(self):
        for v in ('producton','live','production-ish','1','invalid'):
            with self.subTest(v=v):
                os.environ['CYBERSEC_RUNTIME_MODE']=v
                with self.assertRaises(pa.ProductionAdmissionDenied):pa.require_production_admission(action='offline fixture')
    def test_config_nonstrict_labels_compat(self):
        for v in ('lab','diagnostic','test','development','dev','offline',''):
            os.environ['CYBERSEC_EXECUTION_MODE']=v;os.environ['CYBERSEC_RUNTIME_MODE']=v;pa.require_production_admission(action='offline fixture')
    def config(self,url,hosts='',valid=True):
        os.environ['CYBERSEC_WEBHOOK_URL']=url;os.environ['CYBERSEC_WEBHOOK_ALLOWED_HOSTS']=hosts
        r=self.readonly_cli('alert','delivery-config',rc=0 if valid else 1);self.assertIs(r['valid'],valid);return r
    def test_webhook_unset(self):
        r=self.readonly_cli('alert','delivery-config',rc=1);self.assertIs(r['configured'],False)
    def test_webhook_ipv6(self):
        r=self.config('https://[::1]:8443/path','::1');self.assertEqual(r['hostname'],'::1')
    def test_webhook_blank_userinfo(self):self.config('https://@notify.invalid',valid=False)
    def test_webhook_empty_fragment(self):self.config('https://notify.invalid/#',valid=False)
    def test_webhook_empty_port(self):self.config('https://notify.invalid:/path',valid=False)
    def test_webhook_controls(self):
        for u in (' https://notify.invalid','https://notify.invalid\n','https://no\ttify.invalid','https://notify.invalid/a b','https://notify.invalid\\path'):
            with self.subTest(u=u):self.config(u,valid=False)
    def test_webhook_bad_hosts(self):
        for u in ('https://-bad.invalid','https://one..invalid','https://bad_.invalid','https://é.invalid','https://bad.invalid.'):
            with self.subTest(u=u):self.config(u,valid=False)
    def test_webhook_bad_allowlist_fail_closed(self):
        for hosts in ('notify.invalid,','notify.invalid,*','notify.invalid,other.invalid:443','notify.invalid,\nother.invalid','notify.invalid,bad_.invalid'):
            with self.subTest(hosts=hosts):self.config('https://notify.invalid/path',hosts,False)
    def test_webhook_valid_compound(self):
        self.config('https://notify.invalid:443/a?fixture=1',' other.invalid, NOTIFY.INVALID ')
    def test_webhook_deny_does_not_echo_secret(self):
        r=self.config('https://user:fixture-secret@notify.invalid',valid=False);self.assertNotIn('fixture-secret',json.dumps(r))
    def test_webhook_no_implicit_allowlist_if_blank(self):
        r=self.config('https://notify.invalid/path','');self.assertFalse(r['allowed_hosts_configured'])

NEW=[n for n in R15Contracts.__dict__ if n.startswith('test_')]
BASELINE=['test_history_parent_symlink_denied','test_report_parent_symlink_denied','test_history_hardlink_input_denied','test_library_protected_db_denial','test_library_protected_journal_denial','test_export_library_protected_db_denial','test_export_parent_symlink_denied','test_readonly_package_parent_symlink_denied','test_explicit_parent_traversal_denied','test_file_and_directory_fsync','test_config_prod_alias_execution','test_config_prod_alias_runtime','test_config_unknown_mode_denied','test_webhook_blank_userinfo','test_webhook_empty_fragment','test_webhook_empty_port','test_webhook_controls','test_webhook_bad_hosts','test_webhook_bad_allowlist_fail_closed']
def run_selected(tests,scope):
    site=pathlib.Path(sysconfig.get_path('purelib')).resolve()
    assert sys.prefix!=sys.base_prefix and pathlib.Path(cli.__file__).resolve().is_relative_to(site)
    before=tree(site/'cybersec');sentinel=ROOT.parent/'sentinel.txt';pin=digest(sentinel)
    r=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(tests))
    data={'tests':r.testsRun,'failures':len(r.failures),'errors':len(r.errors),'skipped':len(r.skipped),'success':r.wasSuccessful(),'kernel':KERNEL,'blocked_events':blocked,'audit_events':audit_events,'installed_payload_unchanged':before==tree(site/'cybersec'),'outside_sentinel_unchanged':pin==digest(sentinel),'scans':0,'scope':scope}
    (ROOT/'result.json').write_text(json.dumps(data,indent=2))
    return 0 if r.wasSuccessful() and not blocked and not r.skipped and data['installed_payload_unchanged'] and data['outside_sentinel_unchanged'] else 1
if __name__=='__main__':
    chosen=BASELINE if sys.argv[1:]==['--baseline'] else NEW
    sys.exit(run_selected([R15Contracts(n) for n in chosen],'R15 offline transaction and configuration; local or native scoped only'))
