"""Fixed inert watchdog fault fixture. No sockets or scanner invocations."""
import json,os,pathlib,signal,subprocess,sys,time
import gate
import watchdog

def write(path,value):
    with path.open('x') as f:json.dump(value,f,sort_keys=True);f.flush();os.fsync(f.fileno())

def main():
    gate.verify(gate.capture())
    work=pathlib.Path(os.environ['DAY04_EVIDENCE_DIR'])
    write(work/'meter.json',watchdog.supervise('good',True))
    # Ignore TERM only in this bounded, explicitly authorized fault fixture.
    signal.signal(signal.SIGTERM,signal.SIG_IGN)
    child=subprocess.Popen([sys.executable,'-E','-s','-B','-c','import time;time.sleep(30)'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    gate.verify(gate.capture())
    write(work/'ready.json',{'worker':os.getpid(),'child':child.pid,'unit':os.environ['DAY04_UNIT'],'uid':os.getuid()})
    # The independent manager must terminate the group before this finite fallback.
    try:time.sleep(25)
    finally:
        child.kill();child.wait()
    return 4
if __name__=='__main__':raise SystemExit(main())
