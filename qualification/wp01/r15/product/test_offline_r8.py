"""Real installed CLI calls, isolated synthetic metadata only. No scanners."""
import contextlib,hashlib,io,json,os,pathlib,sqlite3,sys,sysconfig,unittest,stat
from offline_guard import install
ROOT=pathlib.Path(os.environ['WP01_R8_SANDBOX']).resolve();os.chdir(ROOT)
PROTECTED=ROOT.parent/'sentinel.txt';EVENTS=[];AUDIT=[];RECEIPTS=[]
KERNEL=install()
def audit(event,args):
    if event.startswith(('socket.connect','socket.bind','socket.getaddrinfo','subprocess.Popen','os.system','os.exec','os.posix_spawn')):
        EVENTS.append(event);raise PermissionError('offline boundary')
    if event=='open' and len(args)==3 and isinstance(args[2],int) and args[2]&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND) and not isinstance(args[0],int):
        p=pathlib.Path(os.fsdecode(args[0])).resolve();AUDIT.append([event,str(p.relative_to(ROOT)) if p.is_relative_to(ROOT) else 'EXTERNAL'])
        if not p.is_relative_to(ROOT):EVENTS.append('outside-write');raise PermissionError('outside fixture')
    if event in ('os.mkdir','os.remove','os.rmdir','os.rename','os.link','os.symlink','os.chmod','os.chown','os.truncate'):
        indices=(0,1) if event in ('os.rename','os.link') else (1,) if event=='os.symlink' else (0,)
        for i in indices:
            if isinstance(args[i],(str,bytes,os.PathLike)):
                p=pathlib.Path(os.fsdecode(args[i])).resolve();AUDIT.append([event,str(p.relative_to(ROOT)) if p.is_relative_to(ROOT) else 'EXTERNAL'])
                if not p.is_relative_to(ROOT):EVENTS.append('outside-mutation');raise PermissionError('outside fixture')
sys.addaudithook(audit)
from cybersec import cli

def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def snapshot(root):
    result={}
    for p in sorted(root.rglob('*')):
        s=p.lstat();k=p.relative_to(root).as_posix()
        if stat.S_ISLNK(s.st_mode):result[k]=['link',os.readlink(p)]
        elif stat.S_ISREG(s.st_mode):result[k]=['file',s.st_size,digest(p),stat.S_IMODE(s.st_mode)]
        elif stat.S_ISDIR(s.st_mode):result[k]=['dir',stat.S_IMODE(s.st_mode)]
        else:result[k]=['other',s.st_mode]
    return result

def invoke(argv):
    out,err=io.StringIO(),io.StringIO()
    with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
        try: rc=cli.main(argv)
        except SystemExit as exc:rc=exc.code
    return rc,out.getvalue(),err.getvalue()

class Contracts(unittest.TestCase):
    def setUp(self):
        self.d=ROOT/self._testMethodName;self.d.mkdir();os.chdir(self.d);self.state=self.d/'state';os.environ['CYBERSEC_HOME']=str(self.state);os.environ['HOME']=str(self.d);self.db=self.state/'cybersec.db'
        self.addCleanup(os.chdir,ROOT)
    def call(self,*args,rc=0):
        result=invoke(list(args));self.assertEqual(result[0],rc,result);return result[1]
    def init(self):self.call('init')
    def sql(self,query):
        with contextlib.closing(sqlite3.connect(self.db.as_uri()+'?mode=ro',uri=True)) as c:return c.execute(query).fetchall()
    def target(self):self.call('target','add','https://fixture.invalid','--authorized')
    def job(self):self.target();self.call('job','create','https://fixture.invalid','--tool','demo')
    def export(self):self.call('report','export','--output','export.json');return self.d/'export.json',self.d/'export.json.manifest.json'
    def unchanged(self,fn):
        before=snapshot(self.d);fn();after=snapshot(self.d);self.assertEqual(after,before);RECEIPTS.append({'test':self._testMethodName,'unchanged_entries':len(before)})
    def test_authorization_and_persisted_queue(self):
        self.call('target','add','https://fixture.invalid');self.unchanged(lambda:self.call('job','create','https://fixture.invalid',rc=2));self.assertEqual(self.sql('SELECT count(*) FROM scan_jobs'),[(0,)])
        self.target();self.call('job','create','https://fixture.invalid');self.assertEqual(self.sql('SELECT tool,status FROM scan_jobs'),[('demo','queued')]);self.call('job','cancel','1');self.assertEqual(self.sql('SELECT status FROM scan_jobs'),[('cancelled',)])
    def test_finding_dedup_and_report(self):
        self.target();argv=('finding','add','https://fixture.invalid','--title','Synthetic review observation','--severity','Info','--type','configuration')
        self.call(*argv);self.call(*argv);self.assertEqual(self.sql('SELECT count(*) FROM normalized_findings'),[(1,)])
        p,m=self.export();d=json.loads(p.read_bytes());self.assertEqual(len(d['findings']),1);self.assertTrue(json.loads(self.call('report','verify','--input',str(p),'--manifest',str(m)))['valid'])
    def test_artifact_import_dedup_and_show(self):
        self.job();p=self.d/'fixture.json';p.write_text('{"findings":[]}');args=('artifact','import','1',str(p),'--source-tool','fixture');self.call(*args);self.call(*args);self.assertEqual(self.sql('SELECT count(*) FROM scan_artifacts'),[(1,)])
        self.call('artifact','show','1','--output','copy.json');self.assertEqual(json.loads((self.d/'copy.json').read_bytes()),{'findings':[]});self.assertEqual(self.sql('SELECT count(*) FROM normalized_findings'),[(0,)])
    def test_empty_alert_queue_read_only(self):
        self.init();self.call('alert','policy-add','fixture');pol=json.loads(self.call('alert','policy-list'));self.assertEqual(len(pol),1)
        self.unchanged(lambda:self.call('alert','claim','--worker-id','fixture'))
    def test_verify_valid_without_database(self):
        p=self.d/'report.json';p.write_bytes(b'{}\n');m=self.d/'manifest.json';m.write_text(json.dumps({'file':p.name,'size_bytes':p.stat().st_size,'sha256':digest(p)}));self.unchanged(lambda:self.call('report','verify','--input',str(p),'--manifest',str(m)));self.assertFalse(self.state.exists())
    def test_verify_bad_manifest_types(self):
        p=self.d/'report.json';p.write_bytes(b'{}');m=self.d/'manifest.json'
        for bad in (b'null',b'[]',b'3',b'"string"',b'\xff'):
            with self.subTest(bad=bad):
                m.write_bytes(bad);self.unchanged(lambda:self.call('report','verify','--input',str(p),'--manifest',str(m),rc=1))
    def test_verify_tamper_no_state(self):
        p=self.d/'report.json';p.write_bytes(b'changed');m=self.d/'manifest.json';m.write_text(json.dumps({'file':p.name,'size_bytes':7,'sha256':'0'*64}));self.unchanged(lambda:self.call('report','verify','--input',str(p),'--manifest',str(m),rc=1))
    def test_export_same_path_denial(self):
        self.init();p=self.d/'report.json';p.write_text('sentinel');self.unchanged(lambda:self.call('report','export','--output',str(p),'--manifest-output',str(p),rc=2))
    def test_export_hardlink_alias_denial(self):
        self.init();p=self.d/'report.json';p.write_text('sentinel');m=self.d/'manifest.json';os.link(p,m);self.unchanged(lambda:self.call('report','export','--output',str(p),'--manifest-output',str(m),rc=2))
    def test_export_symlink_alias_denial(self):
        self.init();p=self.d/'report.json';p.write_text('sentinel');m=self.d/'manifest.json';m.symlink_to(p);self.unchanged(lambda:self.call('report','export','--output',str(p),'--manifest-output',str(m),rc=2))
    def test_export_database_alias_denial(self):
        self.init();p=self.d/'report.json';p.write_text('sentinel');self.unchanged(lambda:self.call('report','export','--output',str(p),'--manifest-output',str(self.db),rc=2));self.assertEqual(self.sql('PRAGMA integrity_check'),[('ok',)])
    def test_export_manifest_parent_file_denial(self):
        self.init();p=self.d/'report.json';p.write_text('sentinel');block=self.d/'notdir';block.write_text('file');self.unchanged(lambda:self.call('report','export','--output',str(p),'--manifest-output',str(block/'manifest.json'),rc=2))
    def test_export_overwrite_distinct_paths(self):
        self.init();p,m=self.export();self.target();self.export();self.assertEqual(len(json.loads(p.read_bytes())['targets']),1);self.assertTrue(json.loads(self.call('report','verify','--input',str(p),'--manifest',str(m)))['valid'])
    def test_fresh_home_export_alias_denial(self):
        p=self.d/'report.json';self.unchanged(lambda:self.call('report','export','--output',str(p),'--manifest-output',str(p),rc=2));self.assertFalse(self.state.exists())

    def test_export_protect_sqlite_sidecars_and_hardlinks(self):
        self.init();alias=self.d/'db-alias';os.link(self.db,alias)
        for bad in (alias, pathlib.Path(str(self.db)+'-wal'),pathlib.Path(str(self.db)+'-shm'),pathlib.Path(str(self.db)+'-journal')):
            with self.subTest(path=bad.name):self.unchanged(lambda:self.call('report','export','--output',str(bad),'--manifest-output','new.json',rc=2))
        self.assertEqual(self.sql('PRAGMA integrity_check'),[('ok',)])
    def test_export_path_ancestor_denial(self):
        self.unchanged(lambda:self.call('report','export','--output','missing','--manifest-output','missing/manifest.json',rc=2));self.assertFalse(self.state.exists())
    def test_verify_boolean_size_denial(self):
        p=self.d/'report.json';p.write_bytes(b'0');m=self.d/'manifest.json';m.write_text(json.dumps({'file':p.name,'size_bytes':True,'sha256':digest(p)}));self.unchanged(lambda:self.call('report','verify','--input',str(p),'--manifest',str(m),rc=1))
    def test_export_default_path_and_no_side_effect_resolver(self):
        from cybersec.config import configured_data_dir
        for val in ('','relative','~/custom'):
            os.environ['CYBERSEC_HOME']=val;expected=self.d/('.cybersec' if not val else 'relative' if val=='relative' else 'custom');self.assertEqual(configured_data_dir().resolve(),expected);self.assertFalse(expected.exists())
        os.environ['CYBERSEC_HOME']=str(self.state);self.init();self.call('report','export');self.assertTrue((self.d/'reports/stage11.json.manifest.json').is_file())

if __name__=='__main__':
    site=pathlib.Path(sysconfig.get_path('purelib')).resolve();assert sys.prefix!=sys.base_prefix and pathlib.Path(cli.__file__).resolve().is_relative_to(site)
    old=snapshot(site/'cybersec');sentinel=digest(PROTECTED);r=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Contracts));new=snapshot(site/'cybersec')
    report={'tests':r.testsRun,'failures':len(r.failures),'errors':len(r.errors),'skipped':len(r.skipped),'success':r.wasSuccessful(),'kernel':KERNEL,'blocked_events':EVENTS,'audit_events':AUDIT,'unchanged_receipts':RECEIPTS,'installed_payload_unchanged':old==new,'outside_sentinel_unchanged':sentinel==digest(PROTECTED),'scans':0,'filesystem_scope':'fixture snapshots plus Python path audit; not complete kernel write audit'}
    (ROOT/'result.json').write_text(json.dumps(report,indent=2));sys.exit(0 if r.wasSuccessful() and not r.skipped and not EVENTS and old==new and sentinel==digest(PROTECTED) else 1)
