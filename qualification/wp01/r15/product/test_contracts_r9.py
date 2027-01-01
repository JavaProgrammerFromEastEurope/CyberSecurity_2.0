"""New nonempty offline workflows against unchanged installed R8 wheel.
No scanner adapters, service starts or deliveries. Disposable synthetic fixtures.
"""
import contextlib, hashlib, io, json, os, pathlib, sqlite3, sys, sysconfig, unittest
from offline_guard import install
ROOT=pathlib.Path(os.environ['WP01_R9_SANDBOX']).resolve()
os.chdir(ROOT)
KERNEL=install()
blocked=[]; audit_events=[]
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def audit(event,args):
    if event.startswith(('socket.','subprocess.Popen','os.system','os.exec','os.posix_spawn')):
        blocked.append(event);raise PermissionError('offline boundary')
    paths=[]
    if event=='open' and len(args)==3 and type(args[2]) is int and args[2]&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND) and not isinstance(args[0],int):paths=[(args[0],None)]
    if event in ('os.mkdir','os.remove','os.rmdir','os.rename','os.link','os.symlink','os.chmod','os.chown','os.truncate'):
        indexes=(0,1) if event in ('os.rename','os.link') else (1,) if event=='os.symlink' else (0,)
        fdindexes={'os.mkdir':(2,), 'os.remove':(1,), 'os.rmdir':(1,), 'os.rename':(2,3),'os.link':(2,3),'os.symlink':(2,), 'os.chmod':(2,), 'os.chown':(3,)}
        d=fdindexes.get(event,())
        paths=[(args[i],args[d[j]] if j<len(d) and len(args)>d[j] else None) for j,i in enumerate(indexes)]
    for value,dirfd in paths:
        if isinstance(value,(str,bytes,os.PathLike)):
            raw=pathlib.Path(os.fsdecode(value))
            if not raw.is_absolute() and isinstance(dirfd,int) and dirfd>=0:
                raw=pathlib.Path(os.readlink(f'/proc/self/fd/{dirfd}'))/raw
            # Python's open audit event does not expose dir_fd. Relative opens
            # remain explicit observations, not proof of kernel path resolution.
            tag='open_relative_unresolved' if event=='open' and not raw.is_absolute() else event
            p=raw.resolve()
            if not p.is_relative_to(ROOT):blocked.append('external:'+event);raise PermissionError('outside disposable fixture')
            audit_events.append([tag,p.relative_to(ROOT).as_posix()])
sys.addaudithook(audit)
from cybersec import cli
from cybersec.pdf_reports import verify_pdf_manifest
URL='https://fixture.invalid'
def item(name,severity='Info',url=URL):
    return {'template-id':name,'title':name,'vuln_type':'fixture','url':url+'/'+name,'severity':severity}
def tree(root):
    return {p.relative_to(root).as_posix():digest(p) for p in root.rglob('*') if p.is_file()}
class Contracts(unittest.TestCase):
    def setUp(self):
        self.home=ROOT/self._testMethodName;self.home.mkdir();os.chdir(self.home)
        os.environ['CYBERSEC_HOME']=str(self.home/'state');os.environ['HOME']=str(self.home);os.environ['TMPDIR']=str(self.home)
        self.db=self.home/'state/cybersec.db'
        self.addCleanup(os.chdir,ROOT)
    def cli(self,*args,rc=0):
        out,err=io.StringIO(),io.StringIO()
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            try:result=cli.main(list(args))
            except SystemExit as exc:result=exc.code
        self.assertEqual(result,rc,(args,out.getvalue(),err.getvalue()))
        self.assertNotIn('Traceback',err.getvalue())
        return out.getvalue()
    def sql(self,statement):
        with contextlib.closing(sqlite3.connect(self.db.as_uri()+'?mode=ro',uri=True)) as c:return c.execute(statement).fetchall()
    def jobs(self,count=2):
        self.cli('target','add',URL,'--authorized')
        for _ in range(count):self.cli('job','create',URL,'--tool','demo')
    def send_fixture(self,job,records):
        file=self.home/f'fixture{job}.json';file.write_text(json.dumps({'findings':records}))
        self.cli('artifact','import',str(job),str(file),'--source-tool','fixture')
    def compare_fixture(self):
        self.jobs(2);self.send_fixture(1,[item('stable'),item('removed'),item('changed','Low')]);self.send_fixture(2,[item('stable'),item('changed','High'),item('added','Critical')])
        self.cli('job','compare','--before','1','--after','2','--output','compare.json')
        return json.loads(pathlib.Path('compare.json').read_bytes())
    def test_comparison_four_real_buckets(self):
        d=self.compare_fixture()
        self.assertEqual(d['summary'],{'added':1,'resolved':1,'unchanged':1,'changed':1,'before_findings':3,'after_findings':3})
        self.assertEqual(d['comparison']['network_requests'],0);self.assertEqual(d['changed'][0]['after']['severity'],'High')
        self.assertEqual(self.sql('SELECT status FROM scan_jobs ORDER BY id'),[('queued',),('queued',)])
    def test_nonempty_history_and_analytics(self):
        self.compare_fixture()
        h=json.loads(self.cli('job','history'));self.assertEqual(len(h['comparisons']),1)
        self.assertEqual(json.loads(self.cli('job','history-show','1'))['result']['summary']['changed'],1)
        a=json.loads(self.cli('job','analytics'));self.assertEqual(a['summary']['comparisons_analyzed'],1);self.assertEqual(a['summary']['added_events'],1)
        self.assertEqual(a['filters']['limit'],1000)
        self.assertEqual(json.loads(self.cli('job','analytics','--target-id','999'))['summary']['comparisons_analyzed'],0)
    def test_history_reappearance_and_report(self):
        self.jobs(3)
        self.send_fixture(1,[item('reappeared')]);self.send_fixture(2,[]);self.send_fixture(3,[item('reappeared')])
        self.cli('job','compare','--before','1','--after','2');self.cli('job','compare','--before','2','--after','3')
        a=json.loads(self.cli('job','analytics'));self.assertEqual(a['summary']['reappeared_findings'],1)
        self.cli('report','history-html');p=pathlib.Path('reports/security-history.html');self.assertIn('reappeared',p.read_text())
    def test_cross_target_compare_denies_without_history(self):
        self.jobs(1);self.cli('target','add','https://other.invalid','--authorized');self.cli('job','create','https://other.invalid')
        before=digest(self.db);self.cli('job','compare','--before','1','--after','2','--output','never.json',rc=2)
        self.assertFalse(pathlib.Path('never.json').exists());self.assertEqual(before,digest(self.db))
    def test_replay_dedup_and_out_of_scope(self):
        self.jobs(1);self.send_fixture(1,[item('valid'),item('external',url='https://other.invalid')])
        for _ in range(2):self.assertIn('imported=1 skipped_out_of_scope=1',self.cli('artifact','replay','1'))
        self.assertEqual(self.sql('SELECT count(*) FROM normalized_findings'),[(1,)])
        self.assertEqual(self.sql('SELECT status FROM scan_jobs'),[('queued',)])
    def test_filtered_artifact_list_validate(self):
        self.jobs(2);self.send_fixture(1,[item('markerone')]);self.send_fixture(2,[item('markertwo')])
        out=self.cli('artifact','list','--job-id','1','--query','markerone')
        self.assertIn('job=#1',out);self.assertNotIn('job=#2',out)
        d=json.loads(self.cli('artifact','validate','2'));self.assertTrue(d['valid']);self.assertEqual(d['finding_candidates'],1)
    def test_invalid_artifact_validation_replay_no_findings(self):
        self.jobs(1);p=pathlib.Path('bad.txt');p.write_text('not json')
        self.cli('artifact','import','1',str(p),'--source-tool','fixture')
        d=json.loads(self.cli('artifact','validate','1',rc=1));self.assertFalse(d['valid']);self.assertEqual(d['artifact_status'],'corrupt')
        self.cli('artifact','replay','1',rc=2);self.assertEqual(self.sql('SELECT count(*) FROM normalized_findings'),[(0,)])
    def test_alert_nonempty_policy_dedup_preview_ack_suppress(self):
        self.compare_fixture();policy=json.loads(self.cli('alert','policy-add','fixture-default'))
        self.assertEqual(set(policy['severities']),{'Critical','High'})
        self.assertEqual(json.loads(self.cli('alert','evaluate','1'))['newly_queued'],2)
        self.assertEqual(json.loads(self.cli('alert','evaluate','1'))['newly_queued'],0)
        events=json.loads(self.cli('alert','events','--status','pending'));self.assertEqual(len(events),2)
        self.assertEqual(set(e['severity'] for e in events),{'Critical','High'})
        e=str(events[0]['id']);preview=json.loads(self.cli('alert','preview',e));self.assertEqual(preview['status'],'pending')
        self.assertEqual(json.loads(self.cli('alert','acknowledge',e))['status'],'acknowledged')
        self.assertEqual(json.loads(self.cli('alert','suppress',str(events[1]['id'])))['status'],'suppressed')
        self.assertEqual(json.loads(self.cli('alert','deliveries')),[])
    def test_filtered_html_default_path(self):
        self.jobs(1);self.cli('target','add','https://other.invalid','--authorized')
        self.cli('finding','add',URL,'--title','Included fixture','--severity','Info','--type','fixture')
        self.cli('finding','add','https://other.invalid','--title','Excluded fixture','--severity','High','--type','fixture')
        self.cli('report','html','--target-id','1')
        p=pathlib.Path('reports/cybersec-report.html');text=p.read_text()
        self.assertIn('Included fixture',text);self.assertNotIn('Excluded fixture',text)
    def test_pdf_default_path_and_manifest(self):
        self.jobs(1);self.cli('finding','add',URL,'--title','Synthetic PDF finding','--severity','Info','--type','fixture')
        self.cli('report','pdf')
        p=pathlib.Path('reports/cybersec-report.pdf');m=pathlib.Path(str(p)+'.manifest.json')
        self.assertTrue(p.read_bytes().startswith(b'%PDF-'));self.assertTrue(verify_pdf_manifest(p,m))
        self.assertEqual(json.loads(m.read_bytes())['findings'],1)
    def test_config_error_existing_file_parent(self):
        # New compound config topology: a configured path has a regular-file ancestor.
        blocking=self.home/'block';blocking.write_text('sentinel')
        os.environ['CYBERSEC_HOME']=str(blocking/'child')
        self.cli('target','list',rc=2)
        self.assertEqual(blocking.read_text(),'sentinel');self.assertFalse(self.db.exists())
    def test_config_default_report_paths_isolated(self):
        # New cross-command defaults for history/PDF/HTML were covered above.
        # This checks invalid analytics bounds without creating an output.
        self.jobs(1);before=digest(self.db)
        self.cli('job','analytics','--limit','0','--output','never.json',rc=2)
        self.assertFalse(pathlib.Path('never.json').exists());self.assertEqual(digest(self.db),before)
if __name__=='__main__':
    site=pathlib.Path(sysconfig.get_path('purelib')).resolve();assert sys.prefix!=sys.base_prefix and pathlib.Path(cli.__file__).resolve().is_relative_to(site)
    before=tree(site/'cybersec');sentinel=ROOT.parent/'sentinel.txt';pin=digest(sentinel)
    r=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Contracts))
    data={'tests':r.testsRun,'failures':len(r.failures),'errors':len(r.errors),'skipped':len(r.skipped),'success':r.wasSuccessful(),'kernel':KERNEL,'blocked_events':blocked,'audit_events':len(audit_events),'installed_payload_unchanged':before==tree(site/'cybersec'),'outside_sentinel_unchanged':pin==digest(sentinel),'scans':0,'scope':'New synthetic nonempty offline CLI workflows; not native acceptance'}
    (ROOT/'result.json').write_text(json.dumps(data,indent=2))
    sys.exit(0 if r.wasSuccessful() and not blocked and not r.skipped and data['installed_payload_unchanged'] and data['outside_sentinel_unchanged'] else 1)
