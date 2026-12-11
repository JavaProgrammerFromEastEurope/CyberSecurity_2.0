"""R20 tests: offline only. PTY fixtures never send YES or access a VM."""
from __future__ import annotations

import hashlib
import io
import json
import os
import pty
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import r20_driver as d
import r20_terminal as t
import r20_forensics as f

class TestProvenance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest=d.integrity()
        cls.report=f.audit(ROOT.parent/d.EVIDENCE, ROOT.parent/d.PREV)
    def test_01_manifest_schema(self):self.assertEqual(self.manifest['schema'],'stage70-r20-pinned-cumulative-v1')
    def test_02_budget(self):self.assertEqual(self.manifest['budgets'],[256,384])
    def test_03_source_pins(self):self.assertEqual(set(self.manifest['files']),d.SOURCE_FILES)
    def test_04_r19_exact(self):self.assertEqual(f.sha(ROOT/d.PARENT),self.manifest['r19_exact_sha256'])
    def test_05_r19_qa_exact(self):self.assertEqual(f.sha(ROOT.parent/d.QA),self.manifest['r19_qa_sha256'])
    def test_06_new_evidence(self):self.assertEqual(f.sha(ROOT.parent/d.EVIDENCE),f.SHA_NEW)
    def test_07_previous_evidence(self):self.assertEqual(f.sha(ROOT.parent/d.PREV),f.SHA_PREVIOUS)
    def test_08_previous_bytes(self):self.assertEqual(self.report['previous_byte_exact'],212)
    def test_09_added_files(self):self.assertEqual(self.report['new_files'],26)
    def test_10_nested_crc(self):self.assertEqual(self.report['nested_zip_crc'],12)
    def test_11_nested_sha(self):self.assertEqual(self.report['nested_zip_sha256'],12)
    def test_12_outer_manifest(self):self.assertEqual(self.report['outer_sha256_entries'],195)
    def test_13_inner_manifest(self):self.assertEqual(self.report['inner_sha256_entries'],203)
    def test_14_latest_review(self):self.assertEqual(self.report['latest_local_review'],'PASS')
    def test_15_no_new_ab(self):self.assertEqual(self.report['new_ubuntu_ab'],'NOT_RUN')
    def test_16_no_quiescence(self):self.assertEqual(self.report['new_post_interrupt_remote_quiescence'],'UNVERIFIED')
    def test_17_no_yes_proof(self):self.assertEqual(self.report['operator_yes_real_mac'],'NOT_VERIFIED')
    def test_18_pid_not_cause(self):self.assertEqual(self.report['causality'],'NOT_PROVEN')
    def test_19_matrix(self):self.assertEqual(self.report['matrix'],'BLOCKED_INCOMPLETE')
    def test_20_r9_gate(self):self.assertEqual(self.report['r9_r8_evidence_admission'],'PRESERVED_FAIL_CLOSED')
    def test_21_stages(self):self.assertEqual(self.report['day04'],'NOT_RUN');self.assertEqual(self.report['stage71'],'NOT_OPENED')
    def test_22_prod(self):self.assertEqual(self.report['production'],'BLOCKED/NO-GO')
    def test_23_no_active(self):self.assertIs(self.manifest['active_scan'],False)
    def test_24_manual_gate(self):self.assertEqual(self.manifest['manual_consent'],d.MANUAL)
    def test_25_readiness_pid_zero(self):self.assertEqual(self.report['historical_pid_denials'],0)
    def test_26_readiness_18(self):self.assertEqual(self.report['historical_url_errors'],18)
    def test_27_readiness_180(self):self.assertEqual(self.report['historical_api_readiness_timeout_seconds'],180)
    def test_28_ctrl_c_history(self):self.assertEqual(self.report['historical_ctrl_c_exit_130_count'],2)
    def test_29_original_is_present(self):
        with zipfile.ZipFile(ROOT/d.PARENT) as z:self.assertIn(d.PARENT_DIR+'/r19_driver.py',z.namelist())
    def test_30_r19_qa_includes_r18(self):
        with zipfile.ZipFile(ROOT.parent/d.QA) as z:self.assertIn('R18_QA_AND_EVIDENCE_IMMUTABLE.zip',z.namelist())

class TestOperatorTTY(unittest.TestCase):
    def test_31_terminal_no_tty_denied(self):
        with tempfile.TemporaryFile() as x:
            with self.assertRaisesRegex(ValueError,'REAL_TTY_REQUIRED'):
                t.require_operator_tty(x.fileno(),x.fileno())
    def test_32_exact_remote_only(self):t.verify_command(['r18_driver.py','--mode','remote-audit'],'remote-audit')
    def test_33_exact_paired_only(self):t.verify_command(['r18_driver.py','--mode','paired-diagnostic'],'paired-diagnostic')
    def test_34_no_unknown_command(self):
        with self.assertRaises(ValueError):t.verify_command(['-c','print(1)'],'remote-audit')
    def test_35_no_other_mode(self):
        with self.assertRaises(ValueError):t.verify_command(['r18_driver.py','--mode','review'],'review')
    def test_36_stream_exact_marker(self):
        m=t.MarkerStream();m.feed(t.QUIESCENCE);self.assertTrue(m.quiescence_seen)
    def test_37_stream_split_marker(self):
        m=t.MarkerStream();m.feed(t.QUIESCENCE[:19]);m.feed(t.QUIESCENCE[19:]);self.assertTrue(m.quiescence_seen)
    def test_38_stream_partial_denied(self):
        m=t.MarkerStream();m.feed(t.QUIESCENCE[:-1]);self.assertFalse(m.quiescence_seen)
    def test_39_r8_marker(self):
        m=t.MarkerStream();m.feed(t.MISSING_R8);self.assertTrue(m.r8_gate_seen)
    def test_40_distinct_markers(self):self.assertNotEqual(t.QUIESCENCE,t.MISSING_R8)
    def test_41_no_generated_yes(self):
        src=(ROOT/'r20_terminal.py').read_text('utf-8')
        for forbidden in ('os.write(master,b\'YES', 'os.write(master, b"YES', 'communicate(input=', 'sendline("YES'):
            self.assertNotIn(forbidden,src)
    def test_42_no_shell(self):self.assertNotIn('shell=True',(ROOT/'r20_terminal.py').read_text())
    def test_43_source_tty_precedes_fork(self):
        src=(ROOT/'r20_terminal.py').read_text();self.assertLess(src.index('saved = termios.tcgetattr(input_fd)'),src.index('pid, master = pty.fork()'))
    def test_44_local_reap_nonowned_refused(self):
        for i in (-1,0,1,'123'):
            with self.assertRaises(ValueError):t.reap_owned_group(i)
    def test_45_not_automatic(self):self.assertNotIn('yes',d.MANUAL)
    def test_46_default_remote_not_in_test(self):
        self.assertIn('require_operator_tty()', (ROOT/'r20_driver.py').read_text())
    def test_47_no_inherited_source_rewrite(self):
        self.assertIn('r19_driver.run_with_pty = run_with_pty',(ROOT/'r20_driver.py').read_text())
    def test_48_ctrl_c_unverified(self):
        self.assertIn('POST_INTERRUPT_REMOTE_QUIESCENCE=UNVERIFIED',(ROOT/'r20_terminal.py').read_text())

class TestLocalAdmissionState(unittest.TestCase):
    def test_49_atomic_negative_state(self):
        with tempfile.TemporaryDirectory() as td:
            d.state_write(td,'UNVERIFIED_AFTER_INTERRUPT')
            v=json.loads((Path(td)/d.STATE).read_text());self.assertEqual(v['state'],'UNVERIFIED_AFTER_INTERRUPT')
            self.assertIs(v['reusable_remote_quiescence_proof'],False)
    def test_50_never_reusable(self):
        with tempfile.TemporaryDirectory() as td:
            for x in ('UNVERIFIED_BEFORE_REMOTE_ACTION','UNVERIFIED_AFTER_ATTEMPT','UNVERIFIED_AFTER_INTERRUPT','LOCAL_AUDIT_ONLY_NOT_REUSABLE'):
                d.state_write(td,x)
                self.assertFalse(json.loads((Path(td)/d.STATE).read_text())['reusable_remote_quiescence_proof'])
    def test_51_invalid_allow_state_refused(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError,'INVALID_ADMISSION_STATE'):d.state_write(td,'REMOTE_PASS')
    def test_52_state_no_automatic_yes(self):
        with tempfile.TemporaryDirectory() as td:
            d.state_write(td,'UNVERIFIED_AFTER_ATTEMPT')
            self.assertFalse(json.loads((Path(td)/d.STATE).read_text())['automatic_yes'])
    def test_53_journal_mode_private(self):
        with tempfile.TemporaryDirectory() as td:
            d.state_write(td,'UNVERIFIED_AFTER_INTERRUPT')
            self.assertEqual(stat.S_IMODE((Path(td)/d.STATE).stat().st_mode),0o600)
    def test_54_state_symlink_dir_denied(self):
        with tempfile.TemporaryDirectory() as td:
            dest=Path(td)/'directory';dest.mkdir();link=Path(td)/'link';link.symlink_to(dest,target_is_directory=True)
            with self.assertRaises(ValueError):d.state_write(link,'UNVERIFIED_AFTER_INTERRUPT')
    def test_55_readonly_cli_no_tty(self):
        with tempfile.TemporaryFile() as inp, tempfile.TemporaryFile() as out:
            with self.assertRaises(ValueError):t._run_owned(['-c','print(1)'],'/', 'remote-audit',input_fd=inp.fileno(),output_fd=out.fileno(),fixture=True)
    def test_56_local_process_sigterm(self):
        child=subprocess.Popen([sys.executable,'-c','import time;time.sleep(20)'],start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            result=t.reap_owned_group(child.pid,grace=.15,kill_wait=.15)
            self.assertIn('SIGTERM',result['signals'])
        finally:
            try:child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=2)
    def test_57_direct_wait_reaped(self):
        child=subprocess.Popen([sys.executable,'-c','pass'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        result=t.wait_owned_child(child.pid,timeout=2)
        self.assertIsNotNone(result)
        child.returncode=os.waitstatus_to_exitcode(result)
    def test_58_synthetic_keyboard_token_no_yes(self):
        # Synthetic PTY fixture proves relay, NOT a real macOS operator YES.
        master,slave=pty.openpty()
        def writer():
            time.sleep(.15)
            try:os.write(master,b'TEST_TOKEN\n')
            except OSError:pass
        th=threading.Thread(target=writer,daemon=True);th.start()
        try:
            code='import sys; s=sys.stdin.readline(); print("FIXTURE_DONE" if s.strip()=="TEST_TOKEN" else "FIXTURE_FAILED",flush=True)'
            result=t._run_owned(['-c',code],'/','paired-diagnostic',input_fd=slave,output_fd=slave,fixture=True)
            self.assertEqual(result['exit_code'],0)
            self.assertFalse(result['consent_was_automated'])
            self.assertEqual(result['local_process_group'],'GONE')
        finally:
            th.join(timeout=.5);os.close(slave);os.close(master)
    def test_59_synthetic_ctrl_c_130(self):
        master,slave=pty.openpty()
        def interrupt():
            time.sleep(.12)
            try:os.write(master,b'\x03')
            except OSError:pass
        th=threading.Thread(target=interrupt,daemon=True);th.start()
        try:
            result=t._run_owned(['-c','import time;time.sleep(20)'],'/','paired-diagnostic',input_fd=slave,output_fd=slave,fixture=True)
            self.assertEqual(result['exit_code'],130)
            self.assertTrue(result['interrupted'])
            self.assertEqual(result['remote_quiescence_after_interrupt'],'UNVERIFIED')
            self.assertFalse(result['remote_quiescence_marker'])
        finally:
            th.join(timeout=.5);os.close(slave);os.close(master)
    def test_60_counters_not_reclassified(self):
        self.assertEqual(f.audit(ROOT.parent/d.EVIDENCE,ROOT.parent/d.PREV)['historical_api_cause'],'UNVERIFIED_NOT_PID_PROOF')

# Diverse malformed ZIP regression probes, one independently counted test each.
def _bad_zip_test(value):
    def test(self):
        with io.BytesIO() as raw:
            with zipfile.ZipFile(raw,'w') as archive:archive.writestr(value,b'evil')
            with zipfile.ZipFile(io.BytesIO(raw.getvalue())) as archive:
                with self.assertRaises(ValueError):f.validate_zip(archive)
    return test

for idx,name in enumerate(('../escape','a/../../escape','/absolute','a\\b','x/../y','q/./../h'),start=61):
    setattr(TestLocalAdmissionState,f'test_{idx:02d}_unsafe_zip_path',_bad_zip_test(name))

if __name__ == '__main__':unittest.main()
