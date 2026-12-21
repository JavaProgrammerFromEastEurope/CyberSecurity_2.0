"""Stage70 R19 POSIX foreground PTY: real keyboard only; owned local PG cleanup.

This wrapper does NOT send consent or execute Docker/SSH itself. A verified
immutable R18 descendant owns all substantive lab safety and R8 evidence gates.
Local kill/wait is not proof of remote quiescence.
"""
from __future__ import annotations
import errno,os,pty,select,signal,sys,termios,time,tty

MARKER=b'[R6_AUDIT] REMOTE_POINT_IN_TIME_QUIESCENCE_PASS'
MISSING_R8=b'R9_R8_EVIDENCE_REQUIRED_FOR_REMOTE'

def check_tty(in_fd=0,out_fd=1):
    if not os.isatty(in_fd) or not os.isatty(out_fd):
        raise ValueError('R19_REAL_OPERATOR_TTY_REQUIRED_NO_AUTOMATED_YES')
    return True

def marker_window(prev, new, size=384):
    return (prev+new)[-size:]

def observed(window, marker=MARKER):
    return marker in window

def group_exists(pid):
    try:os.killpg(pid,0);return True
    except ProcessLookupError:return False

def reap_group(pid, *, reason='interrupt', grace=1.5, max_wait=1.5):
    """Kill only our pty.fork-owned process group; bounded TERM then KILL.

    PID must refer to a NEW session leader, never a PID copied from history.
    Caller must own the child created by pty.fork. Return no false guarantees.
    """
    if type(pid) is not int or pid<=1:raise ValueError('R19_INVALID_OWNED_PROCESS_GROUP')
    events=[]
    if not group_exists(pid):return {'signals':events,'group':'ALREADY_GONE'}
    for sig,name,delay in ((signal.SIGTERM,'SIGTERM',grace),(signal.SIGKILL,'SIGKILL',max_wait)):
        try:os.killpg(pid,sig);events.append(name)
        except ProcessLookupError:return {'signals':events,'group':'GONE'}
        until=time.monotonic()+max(0.0,delay)
        while time.monotonic()<until:
            if not group_exists(pid):return {'signals':events,'group':'GONE'}
            time.sleep(.025)
    return {'signals':events,'group':'UNVERIFIED_AFTER_SIGKILL' if group_exists(pid) else 'GONE'}

def drain_reap(pid, deadline=2.0):
    """Reap the immediate child without any indefinite waitpid."""
    until=time.monotonic()+deadline
    while True:
        try:done,status=os.waitpid(pid,os.WNOHANG)
        except ChildProcessError:return None
        if done==pid:return status
        if time.monotonic()>=until:return None
        time.sleep(.02)

def run_with_pty(argv,cwd,mode, *, source_tty_fd=0, output_fd=1):
    check_tty(source_tty_fd,output_fd)
    if mode not in ('remote-audit','paired-diagnostic'):
        raise ValueError('R19_PTY_MODE_DENIED')
    if not isinstance(argv,list) or not argv or not all(isinstance(s,str) for s in argv):
        raise ValueError('R19_UNVERIFIED_COMMAND')
    # pty.fork creates a NEW controlling terminal, process session and PG.
    # The inherited R18->R15 code reads typed operator input from that PTY.
    pid,master=pty.fork()
    if pid==0:
        try:
            os.chdir(cwd)
            os.execv(sys.executable,[sys.executable,*argv])
        except BaseException:os._exit(127)
    saved=termios.tcgetattr(source_tty_fd)
    buffer=b'';seen_marker=False;seen_r8=False;interrupted=False
    status=None;finished=False;drain_until=None;post_exit_group='UNVERIFIED'
    try:
        tty.setraw(source_tty_fd)
        while True:
            if not finished:
                try:done,ws=os.waitpid(pid,os.WNOHANG)
                except ChildProcessError:done,ws=pid,None
                if done==pid:
                    status=ws;finished=True;drain_until=time.monotonic()+.6
            fds=[master] if finished else [master,source_tty_fd]
            ready,_,_=select.select(fds,[],[],.1)
            if master in ready:
                try:data=os.read(master,65536)
                except OSError as exc:
                    if exc.errno==errno.EIO:data=b''
                    else:raise
                if data:
                    combined=buffer+data
                    seen_marker=seen_marker or MARKER in combined
                    seen_r8=seen_r8 or MISSING_R8 in combined
                    buffer=marker_window(buffer,data)
                    os.write(output_fd,data)
                elif finished:break
            if source_tty_fd in ready and not finished:
                data=os.read(source_tty_fd,4096)
                if not data:interrupted=True;break
                if b'\x03' in data:
                    interrupted=True
                    try:os.killpg(pid,signal.SIGINT)
                    except ProcessLookupError:pass
                    break
                # The only input path is the real keyboard. Never generate YES.
                os.write(master,data)
            if finished and (master not in ready or time.monotonic()>=drain_until):break
    except (KeyboardInterrupt,EOFError,BrokenPipeError, OSError):
        interrupted=True
    finally:
        termios.tcsetattr(source_tty_fd,termios.TCSADRAIN,saved)
        if interrupted or not finished or group_exists(pid):
            outcome=reap_group(pid)
            post_exit_group=outcome['group']
            print('\n[R19] OWNED_LOCAL_GROUP_REAP '+repr(outcome),file=sys.stderr,flush=True)
        else:post_exit_group='GONE'
        if not finished:
            status=drain_reap(pid)
        # The immediate child can remain a zombie until waitpid.  Only count
        # the group as gone once its direct child has been waited AND a fresh
        # killpg(..., 0) reports absence. Never treat a SIGKILL send as proof.
        if status is not None and not group_exists(pid):
            post_exit_group='GONE'
        os.close(master)
    code=130 if interrupted else (os.waitstatus_to_exitcode(status) if status is not None else 4)
    # An unexpected remaining child PG means unsafe local lifecycle even if
    # its group was subsequently killed; never label this clean PASS.
    if post_exit_group!='GONE' or (not interrupted and status is None):code=130 if interrupted else 4
    if mode=='remote-audit' and code==0 and not seen_marker:code=4
    if seen_r8:
        print('[R19] EXACT_R9_R8_EVIDENCE_REQUIRED_FOR_REMOTE; NO_BYPASS',file=sys.stderr,flush=True)
        code=4
    if interrupted:
        print('[R19] REMOTE_QUIESCENCE_UNVERIFIED_AFTER_INTERRUPT; REMOTE-AUDIT_REQUIRED',file=sys.stderr,flush=True)
    return {'exit_code':code,'remote_quiescence_marker':seen_marker,
        'r8_admission_missing':seen_r8,'interrupted':interrupted,
        'local_process_group':post_exit_group,
        'remote_quiescence_after_interrupt':'UNVERIFIED' if interrupted else 'NOT_ATTESTED_BY_LOCAL_REAP',
        'consent_was_automated':False}
