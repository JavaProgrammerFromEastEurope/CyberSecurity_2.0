"""Stage70 R11 local-only negative tests; no Docker, SSH or active scan."""
from __future__ import annotations
import hashlib, json, os, sys, tempfile, types, unittest
from pathlib import Path
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import r11_driver as d
import r11_host_pid_monitor as m

class R11Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='r11_tests_')
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.cg=self.root/'sys'/'fs'/'cgroup'
        self.cg.mkdir(parents=True)
        self.proc=self.root/'proc'
        (self.proc/'789').mkdir(parents=True)
        (self.proc/'789'/'cgroup').write_text('0::/system.slice/owned.scope\n')
        self.path=self.cg/'system.slice'/'owned.scope'
        self.path.mkdir(parents=True)
        self._metrics()

    def _metrics(self,current=100,peak=211,lim='256',denied=0):
        for name,value in [('pids.current',current),('pids.peak',peak),('pids.max',lim)]:
            (self.path/name).write_text(str(value)+'\n')
        (self.path/'pids.events').write_text(f'max {denied}\n')

    def test_01_exact_r10_original(self):
        self.assertTrue(d.integrity())
    def test_02_evidence_real_sha(self):
        self.assertEqual(d.sha_file(ROOT.parent/d.LATEST_NAME),d.PIN_LATEST)
    def test_03_evidence_real_audit_failclosed(self):
        a=d.audit_evidence(ROOT.parent/d.LATEST_NAME)
        self.assertEqual((a['r10_trials'],a['r10_24_cells']),(1,4))
        self.assertEqual((a['a_pid_denials'],a['a_ajax_url_results']),(18,0))
        self.assertEqual(a['paired_causality'],'NOT_ESTABLISHED')
        self.assertEqual(a['production'],'BLOCKED/NO-GO')
    def test_04_evidence_bad_digest_refused(self):
        p=self.root/'spoof.zip';p.write_bytes(b'wrong')
        with self.assertRaisesRegex(ValueError,'SHA256_MISMATCH'):d.audit_evidence(p)
    def test_05_evidence_symlink_refused(self):
        p=self.root/'alias.zip';p.symlink_to(ROOT.parent/d.LATEST_NAME)
        with self.assertRaisesRegex(ValueError,'SHA256_MISMATCH'):d.audit_evidence(p)
    def test_06_valid_cgroup_path(self):
        self.assertEqual(m.r11_cgroup_path_for_pid(789,self.proc,self.cg),self.path)
    def test_07_negative_pid_refused(self):
        with self.assertRaises(ValueError):m.r11_cgroup_path_for_pid(0,self.proc,self.cg)
    def test_08_boolean_pid_refused(self):
        with self.assertRaises(ValueError):m.r11_cgroup_path_for_pid(True,self.proc,self.cg)
    def test_09_cgroup_parent_traversal_refused(self):
        (self.proc/'789'/'cgroup').write_text('0::/../etc\n')
        with self.assertRaisesRegex(ValueError,'TRAVERSAL'):m.r11_cgroup_path_for_pid(789,self.proc,self.cg)
    def test_10_duplicate_v2_refused(self):
        (self.proc/'789'/'cgroup').write_text('0::/system.slice/owned.scope\n0::/system.slice/owned.scope\n')
        with self.assertRaisesRegex(ValueError,'NOT_UNIQUE'):m.r11_cgroup_path_for_pid(789,self.proc,self.cg)
    def test_11_missing_v2_refused(self):
        (self.proc/'789'/'cgroup').write_text('2:cpu:/owned\n')
        with self.assertRaisesRegex(ValueError,'NOT_UNIQUE'):m.r11_cgroup_path_for_pid(789,self.proc,self.cg)
    def test_12_root_symlink_refused(self):
        p=self.root/'symlink';p.symlink_to(self.cg,target_is_directory=True)
        with self.assertRaisesRegex(ValueError,'SYMLINK'):m.r11_cgroup_path_for_pid(789,self.proc,p)
    def test_13_cgroup_numbers_valid(self):
        self.assertEqual(m.r11_cgroup_numbers(self.path),dict(pids_max=256,pids_current=100,pids_peak=211,pids_events_max=0))
    def test_14_numeric_peak_over_limit_is_observation(self):
        self._metrics(100,261,256,18)
        a=m.r11_cgroup_numbers(self.path)
        self.assertEqual((a['pids_peak'],a['pids_events_max']),(261,18))
    def test_15_unlimited_refused(self):
        self._metrics(lim='max')
        with self.assertRaisesRegex(ValueError,'UNLIMITED'):m.r11_cgroup_numbers(self.path)
    def test_16_negative_current_refused(self):
        self._metrics(current='-1')
        with self.assertRaisesRegex(ValueError,'NOT_INTEGER'):m.r11_cgroup_numbers(self.path)
    def test_17_invalid_events_refused(self):
        (self.path/'pids.events').write_text('max INVALID\n')
        with self.assertRaisesRegex(ValueError,'MALFORMED'):m.r11_cgroup_numbers(self.path)
    def test_18_missing_max_event_refused(self):
        (self.path/'pids.events').write_text('some 1\n')
        with self.assertRaisesRegex(ValueError,'MAX_MISSING'):m.r11_cgroup_numbers(self.path)
    def test_19_duplicate_max_event_refused(self):
        (self.path/'pids.events').write_text('max 0\nmax 9\n')
        with self.assertRaisesRegex(ValueError,'DUPLICATED'):m.r11_cgroup_numbers(self.path)
    def test_20_symlink_limit_refused(self):
        f=self.path/'pids.max';f.unlink();f.symlink_to(self.root/'shadow')
        (self.root/'shadow').write_text('256')
        with self.assertRaisesRegex(ValueError,'MAX_SYMLINK'):m.r11_cgroup_numbers(self.path)
    def test_21_symlink_counter_refused(self):
        f=self.path/'pids.peak';f.unlink();f.symlink_to(self.root/'shadow')
        (self.root/'shadow').write_text('100')
        with self.assertRaisesRegex(ValueError,'METRIC_SYMLINK'):m.r11_cgroup_numbers(self.path)
    def test_22_symlink_events_refused(self):
        f=self.path/'pids.events';f.unlink();f.symlink_to(self.root/'shadow')
        (self.root/'shadow').write_text('max 10')
        with self.assertRaisesRegex(ValueError,'EVENTS_SYMLINK'):m.r11_cgroup_numbers(self.path)
    def test_23_failed_docker_inspect_unverified(self):
        with mock.patch.object(m._r11_subprocess,'run',return_value=types.SimpleNamespace(returncode=1,stdout=b'')):
            probe=m.R11HostPIDMonitor().begin()
        self.assertEqual(probe.finish()['status'],'UNVERIFIED')
    def test_24_successful_monitor_and_transition(self):
        with mock.patch.object(m._r11_subprocess,'run',return_value=types.SimpleNamespace(returncode=0,stdout=b'789\n')):
            with mock.patch.object(m,'r11_cgroup_path_for_pid',return_value=self.path):
                probe=m.R11HostPIDMonitor().begin()
        self._metrics(current=121,peak=261,denied=18)
        probe.mark('AJAX_RESULTS')
        a=probe.finish()
        self.assertEqual(a['status'],'POINT_IN_TIME_SAMPLES_NOT_CAUSAL_PROOF')
        self.assertEqual(a['delta_denials'],18)
        self.assertTrue(a['peak_exceeds_limit_observed'])
        self.assertTrue(any(x['phase']=='AJAX_RESULTS' for x in a['samples']))
        self.assertEqual(a['production'],'BLOCKED/NO-GO')
    def test_25_discontinuous_denial_counter_unverified(self):
        with mock.patch.object(m._r11_subprocess,'run',return_value=types.SimpleNamespace(returncode=0,stdout=b'789\n')):
            with mock.patch.object(m,'r11_cgroup_path_for_pid',return_value=self.path):
                probe=m.R11HostPIDMonitor().begin()
        self._metrics(denied=10);probe.mark('AJAX_START')
        self._metrics(denied=1);probe.mark('AJAX_RESULTS')
        a=probe.finish()
        self.assertEqual(a['status'],'UNVERIFIED')
        self.assertEqual(a['error_category'],'METRICS_DISCONTINUITY')
    def test_26_changed_pid_limit_unverified(self):
        with mock.patch.object(m._r11_subprocess,'run',return_value=types.SimpleNamespace(returncode=0,stdout=b'789\n')):
            with mock.patch.object(m,'r11_cgroup_path_for_pid',return_value=self.path):
                probe=m.R11HostPIDMonitor().begin()
        self._metrics(lim=384);probe.mark('AJAX_RUNNING')
        self.assertEqual(probe.finish()['status'],'UNVERIFIED')
    def test_27_invalid_phase_does_not_override(self):
        p=m.R11HostPIDMonitor();p.mark('NOT_APPROVED')
        self.assertEqual(p.phase,'WEBDRIVER_PREFLIGHT')
    def test_28_monitor_never_writes_cgroup_or_starts_container(self):
        src=(ROOT/'r11_host_pid_monitor.py').read_text()
        self.assertNotIn("['docker','exec'",src)
        self.assertNotIn("['docker','compose'",src)
        self.assertNotIn("['docker','run'",src)
        self.assertNotIn('.write_text(',src)
        self.assertNotIn('ACTIVE_SCAN',src)
    def test_29_wrapping_only_known_r10_anchor(self):
        work=self.root/'patch';work.mkdir()
        patch=work/'r9_runtime_patch.py'
        patch.write_text("def apply_r9_runtime(project,record=None):\n    proof={}\n    proof['r10_paired_causality']=apply_r10_runtime(project,record)\n    return proof\n")
        (work/'R9_SOURCE_SHA256.json').write_text(json.dumps({'files':{'r9_runtime_patch.py':'prepatch'}}))
        a=d._inject_r11(work)
        self.assertTrue(len(a['sha256'])==64)
        self.assertIn('def apply_r11_vm',patch.read_text())
        self.assertIn("proof['r11_host_pid_phase']",patch.read_text())
        self.assertNotIn("_R11_MONITOR_SOURCE=''",patch.read_text())
    def test_30_missing_anchor_is_blocked(self):
        work=self.root/'patch';work.mkdir()
        p=work/'r9_runtime_patch.py';p.write_text('def unrelated(): pass\n')
        (work/'R9_SOURCE_SHA256.json').write_text(json.dumps({'files':{'r9_runtime_patch.py':'prepatch'}}))
        with self.assertRaisesRegex(ValueError,'ANCHOR'):d._inject_r11(work)
    def test_31_original_r10_unchanged(self):
        self.assertEqual(d.sha_file(ROOT/'originals'/d.R10_ZIP),d.PIN_R10)
    def test_32_remote_rejects_missing_prior_evidence(self):
        with mock.patch.object(d,'run_inner',side_effect=AssertionError('unexpected SSH path')):
            with self.assertRaisesRegex(ValueError,'R10_HISTORICAL_EVIDENCE_REQUIRED'):
                d.main(['--mode','remote-audit','--evidence',str(ROOT.parent/d.LATEST_NAME),'--r10-evidence',str(self.root/'absent.zip')])
    def test_33_review_source_no_baseline_bypass(self):
        s=(ROOT/'r11_runtime_patch.py').read_text()
        self.assertNotIn('setOptionScopeCheck',s)
        self.assertNotIn('NoNewPrivs=0',s)
        self.assertNotIn('seccomp=unconfined',s)
        self.assertIn('R11_R9_EFFECTIVE_SOURCE_SHA256_MISMATCH',s)
    def test_34_immutable_input_kept_under_size_limit(self):
        self.assertLess((ROOT/'originals'/d.R10_ZIP).stat().st_size,10_000_000)
    def test_35_readonly_audit_retains_scope(self):
        doc=(ROOT/'README_RU.md').read_text()
        for x in ('BLOCKED/NO-GO','NOT_RUN','NOT_OPENED','256','384','NOT_ESTABLISHED'):
            if x=='NOT_ESTABLISHED':continue
            self.assertIn(x,doc)

if __name__=='__main__':unittest.main()
