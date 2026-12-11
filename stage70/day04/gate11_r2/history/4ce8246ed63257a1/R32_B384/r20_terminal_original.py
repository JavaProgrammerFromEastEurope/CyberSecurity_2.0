"""R20 guarded foreground PTY for exact R19->R18 remote modes.

Does NOT synthesize operator replies. Tests may operate on a synthetic, local
pty fixture, never a remote target. Owned-process-group cleanup is local only.
"""
from __future__ import annotations

import errno
import os
import pty
import select
import signal
import sys
import termios
import time
import tty

QUIESCENCE = b'[R6_AUDIT] REMOTE_POINT_IN_TIME_QUIESCENCE_PASS'
MISSING_R8 = b'R9_R8_EVIDENCE_REQUIRED_FOR_REMOTE'


def require_operator_tty(input_fd=0, output_fd=1):
    if not os.isatty(input_fd) or not os.isatty(output_fd):
        raise ValueError('R20_REAL_TTY_REQUIRED_NO_AUTOMATED_YES')
    return True


def verify_command(argv, mode):
    if mode not in ('remote-audit', 'paired-diagnostic') or argv != ['r18_driver.py', '--mode', mode]:
        raise ValueError('R20_ONLY_EXACT_INHERITED_REMOTE_MODES')
    return True


class MarkerStream:
    def __init__(self):
        self.tail = b''
        self.quiescence_seen = False
        self.r8_gate_seen = False

    def feed(self, chunk):
        # Never retain a full transcript (operator input or private VM output).
        window = self.tail + chunk
        self.quiescence_seen |= QUIESCENCE in window
        self.r8_gate_seen |= MISSING_R8 in window
        self.tail = window[-max(len(QUIESCENCE), len(MISSING_R8)):]


def _exists(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # Never assume absence after EPERM.


def reap_owned_group(pgid, *, grace=0.6, kill_wait=0.6):
    """Only call with the immediate pty.fork-owned session leader PID."""
    if type(pgid) is not int or pgid <= 1:
        raise ValueError('R20_NOT_OWNED_GROUP')
    events = []
    if not _exists(pgid):
        return {'signals': events, 'group': 'GONE'}
    for sig, name, duration in ((signal.SIGTERM, 'SIGTERM', grace),
                                (signal.SIGKILL, 'SIGKILL', kill_wait)):
        try:
            os.killpg(pgid, sig)
            events.append(name)
        except ProcessLookupError:
            return {'signals': events, 'group': 'GONE'}
        end = time.monotonic() + max(0.0, duration)
        while time.monotonic() < end:
            if not _exists(pgid):
                return {'signals': events, 'group': 'GONE'}
            time.sleep(.025)
    return {'signals': events, 'group': 'GONE' if not _exists(pgid) else 'UNVERIFIED'}


def wait_owned_child(pid, *, timeout=1.5):
    end = time.monotonic() + timeout
    while True:
        try:
            result, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return None
        if result == pid:
            return status
        if time.monotonic() >= end:
            return None
        time.sleep(.02)


def _pty_child(argv, cwd):
    # No shell, no environment override, no privilege escalation.
    os.chdir(cwd)
    os.execv(sys.executable, [sys.executable, *argv])


def _run_owned(argv, cwd, mode, *, input_fd=0, output_fd=1, fixture=False):
    require_operator_tty(input_fd, output_fd)
    if not fixture:
        verify_command(argv, mode)
    # IMPORTANT: tcgetattr happens BEFORE fork; otherwise failure could leave
    # an unowned child. The returned child PID is exclusively ours.
    saved = termios.tcgetattr(input_fd)
    pid, master = pty.fork()
    if pid == 0:
        try:
            _pty_child(argv, cwd)
        except BaseException:
            os._exit(127)
    stream = MarkerStream()
    interrupted = False
    status = None
    waited = False
    child_exited = False
    master_eof = False
    reaping = {'signals': [], 'group': 'UNVERIFIED'}
    raw_enabled = False
    try:
        tty.setraw(input_fd)
        raw_enabled = True
        while True:
            if not child_exited:
                try:
                    dead, state = os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    dead, state = pid, None
                if dead == pid:
                    status = state
                    child_exited = True
                    waited = state is not None
            read_list = [master]
            if not child_exited:
                read_list.append(input_fd)
            ready, _, _ = select.select(read_list, [], [], .08)
            if master in ready:
                try:
                    data = os.read(master, 16384)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        data = b''
                    else:
                        raise
                if data:
                    stream.feed(data)
                    # No logs or persistent capture of operator-supplied data.
                    os.write(output_fd, data)
                else:
                    master_eof = True
            if input_fd in ready and not child_exited:
                data = os.read(input_fd, 4096)
                if not data:
                    interrupted = True
                    break
                if b'\x03' in data:
                    interrupted = True
                    try:
                        os.killpg(pid, signal.SIGINT)
                    except ProcessLookupError:
                        pass
                    break
                os.write(master, data)  # Only bytes typed on live operator terminal.
            if child_exited and master_eof:
                break
            if child_exited and not master_eof:
                # Some subprocess retained PTY fds; never wait forever after
                # the tracked child exits. Drain only a bounded small window.
                until = time.monotonic() + .25
                while time.monotonic() < until:
                    try:
                        pending, _, _ = select.select([master], [], [], .03)
                        if not pending:
                            continue
                        b = os.read(master, 16384)
                        if not b:
                            break
                        stream.feed(b)
                        os.write(output_fd, b)
                    except OSError:
                        break
                break
    except (KeyboardInterrupt, EOFError, BrokenPipeError, OSError):
        interrupted = True
    finally:
        try:
            if raw_enabled:
                termios.tcsetattr(input_fd, termios.TCSADRAIN, saved)
        finally:
            try:
                # Reap only our just-forked PG. Sending SIGINT is graceful,
                # but SIGTERM/KILL are bounded and followed by waitpid.
                if interrupted or not child_exited or _exists(pid):
                    reaping = reap_owned_group(pid)
                else:
                    reaping = {'signals': [], 'group': 'GONE'}
                if not waited:
                    late = wait_owned_child(pid)
                    if late is not None:
                        status, waited = late, True
                if waited and not _exists(pid):
                    reaping['group'] = 'GONE'
            finally:
                os.close(master)
    code = 130 if interrupted else (os.waitstatus_to_exitcode(status) if waited else 4)
    if reaping['group'] != 'GONE' or not waited:
        code = 130 if interrupted else 4
    # A parsed marker is evidence only for THIS read-only command, and only
    # with a verified exit 0, no missing original R8 prerequisite, and reaping.
    remote_ok = bool(mode == 'remote-audit' and code == 0 and stream.quiescence_seen
                     and not stream.r8_gate_seen and not interrupted
                     and reaping['group'] == 'GONE')
    if mode == 'remote-audit' and not remote_ok:
        code = 130 if interrupted else 4
    if stream.r8_gate_seen:
        code = 4
    if interrupted:
        print('[R20] POST_INTERRUPT_REMOTE_QUIESCENCE=UNVERIFIED; NEW_REMOTE_AUDIT_REQUIRED',
              file=sys.stderr, flush=True)
    if not remote_ok and mode == 'remote-audit':
        print('[R20] REMOTE_AUDIT_NOT_ADMITTED; R8_GATE_UNCHANGED',file=sys.stderr,flush=True)
    return {
        'exit_code': code,
        'remote_quiescence_marker': remote_ok,
        'r8_admission_missing': stream.r8_gate_seen,
        'interrupted': interrupted,
        'local_process_group': reaping['group'],
        'remote_quiescence_after_interrupt': 'UNVERIFIED' if interrupted else 'NOT_ATTESTED_BY_LOCAL_REAP',
        'consent_was_automated': False,
        'operator_tty': 'REQUIRED',
        'signal_events': reaping['signals'],
        'causality': 'NOT_PROVEN',
    }


def run_with_pty(argv, cwd, mode, *, source_tty_fd=0, output_fd=1):
    return _run_owned(argv, cwd, mode, input_fd=source_tty_fd, output_fd=output_fd)
