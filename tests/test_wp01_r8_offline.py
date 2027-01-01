"""WP01 R8 synthetic offline CLI contracts (portable CI form).

The native installed-wheel suite additionally uses seccomp and filesystem
audit receipts. This suite is not a substitute for native qualification.
No live scanner, worker execution, or network service is invoked.
"""
import contextlib
import hashlib
import io
import json
import os
import pathlib
import sqlite3
import stat
import tempfile
import unittest
from unittest import mock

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
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        old_cwd = pathlib.Path.cwd()
        self.addCleanup(os.chdir, old_cwd)
        self.d = pathlib.Path(temporary.name).resolve()
        os.chdir(self.d)
        self.state = self.d / 'state'
        self.db = self.state / 'cybersec.db'
        env = mock.patch.dict(os.environ, {'CYBERSEC_HOME': str(self.state), 'HOME': str(self.d)})
        env.start()
        self.addCleanup(env.stop)
        # Portable in-process guard; native seccomp and strace evidence remain separate.
        for target in ('socket.socket.connect', 'socket.socket.connect_ex',
                       'socket.getaddrinfo', 'subprocess.Popen', 'os.system'):
            guard = mock.patch(target, side_effect=AssertionError('offline contract attempted external operation'))
            guard.start()
            self.addCleanup(guard.stop)
    def call(self,*args,rc=0):
        result=invoke(list(args));self.assertEqual(result[0],rc,result);return result[1]
    def init(self):self.call('init')
    def sql(self,query):
        with contextlib.closing(sqlite3.connect(self.db.as_uri()+'?mode=ro',uri=True)) as c:return c.execute(query).fetchall()
    def target(self):self.call('target','add','https://fixture.invalid','--authorized')
    def job(self):self.target();self.call('job','create','https://fixture.invalid','--tool','demo')
    def export(self):self.call('report','export','--output','export.json');return self.d/'export.json',self.d/'export.json.manifest.json'
    def unchanged(self,fn):
        before=snapshot(self.d);fn();after=snapshot(self.d);self.assertEqual(after,before)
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

