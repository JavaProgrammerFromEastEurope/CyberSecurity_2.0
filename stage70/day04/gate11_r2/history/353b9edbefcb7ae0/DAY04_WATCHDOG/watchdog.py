"""Fixed static fixture diagnostics. No scanner, proxy or configurable targets."""
import argparse, ctypes, hashlib, json, os, pathlib, signal, socket, subprocess, sys, tempfile, threading, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import meter as m
import reference_runtime as r
ROOT=pathlib.Path(__file__).resolve().parent
MODES=('good','unauthorized','wrong_path','term','kill')
GATE={'active_scan':'NOT_RUN','general_scanner_admission':'BLOCKED','lab_admission':'BLOCKED','day03_matrix':'1/12','production':'BLOCKED/NO-GO','day05':'NOT_OPENED','stage71':'NOT_OPENED'}

def check(ok,msg):
    if not ok: raise ValueError(msg)

def read_cgroup():
    check(sys.platform=='linux','LINUX_REQUIRED')
    lines=pathlib.Path('/proc/self/cgroup').read_text().splitlines();check(len(lines)==1 and lines[0].startswith('0::/'),'CGROUP_V2_REQUIRED')
    rel=lines[0][3:];check('..' not in pathlib.PurePosixPath(rel).parts,'CGROUP_PATH')
    p=pathlib.Path('/sys/fs/cgroup')/rel.lstrip('/')
    # On a private cgroup namespace the root is the actual service cgroup.
    def val(name):return (p/name).read_text().strip()
    status=dict(l.split(':',1) for l in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in l)
    return {'path':rel,'pids_max':val('pids.max'),'pids_current':int(val('pids.current')),'pids_peak':int(val('pids.peak')),'pids_events':dict((a,int(b)) for a,b in (l.split() for l in val('pids.events').splitlines())), 'interfaces':sorted(x.name for x in pathlib.Path('/sys/class/net').iterdir()),'ipv4_routes':pathlib.Path('/proc/net/route').read_text().splitlines()[1:],'no_new_privs':status['NoNewPrivs'].strip()}

def verify_os(d):
    check(d['pids_max']=='384' and 0<d['pids_current']<=d['pids_peak']<=384,'PID384_NOT_ENFORCED')
    check(d['pids_events'].get('max')==0,'PID_DENIAL')
    check(d['interfaces']==['lo'] and not d['ipv4_routes'],'NETWORK_ISOLATION_REQUIRED')
    check(d['no_new_privs']=='1','NO_NEW_PRIVS_REQUIRED')

def write(path,d):
    tmp=path.with_suffix('.tmp');tmp.write_text(json.dumps(d,sort_keys=True));os.replace(tmp,path)

def approval(port):
    keys={k:Ed25519PrivateKey.generate() for k in ('requester','reviewer')};reg={'schema':'reference-ed25519-v1','keys':{k:{'role':k,'public_key':v.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex(),'enabled':True} for k,v in keys.items()}}
    now=r.utc_now();body={'schema':'day04-reference-v1','mode':'REFERENCE_ONLY','fixture':r.FIXTURE,'baseline_sha256':r.BASE,'approval_id':'WATCHDOG_FIXTURE','requester':'requester','reviewer':'reviewer','issued':now-1,'expires':now+120,'pid_budget':384,'max_requests':1,'max_seconds':20,'fixture_port':port}
    sig={k:v.sign(r.DOMAIN+k.encode()+b'\0'+r.canonical(body)).hex() for k,v in keys.items()};return body,sig,reg,r.sha(r.canonical(reg))

def worker(mode,work,strict):
    if strict:verify_os(read_cgroup())
    if mode=='kill':signal.signal(signal.SIGTERM,signal.SIG_IGN)
    ledger=r.Ledger(work/'ledger');s=m.listen()
    try:
        body,sig,reg,pin=approval(s.getsockname()[1]);a=m.Meter(s,body,sig,reg,pin,ledger)
        result=[];t=threading.Thread(target=lambda:result.append(a.run()),daemon=True);t.start()
        end=time.monotonic()+2
        while not s.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN):
            check(time.monotonic()<end,'LISTEN_TIMEOUT');time.sleep(.005)
        with socket.create_connection(('127.0.0.1',a.port),timeout=2) as c:
            if mode in ('term','kill'):
                c.sendall(b'GET / HTTP/1.1\r\n')
                while ledger.status(a.id)[1]!=1:
                    check(time.monotonic()<end,'RESERVATION_TIMEOUT');time.sleep(.01)
                child=subprocess.Popen([sys.executable,'-B','-c','import time;time.sleep(60)'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                write(work/'ready.json',{'id':a.id,'digest':r.sha(r.canonical(body)),'child':child.pid,'reserved':1})
                # Intentionally hang only in the fixed watchdog fault fixture.
                while True:time.sleep(1)
            token=a.token if mode!='unauthorized' else 'invalid';path='/other' if mode=='wrong_path' else '/'
            c.sendall(f'GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{a.port}\r\nAuthorization: Bearer {token}\r\n\r\n'.encode());data=b''
            try:
                while True:
                    piece=c.recv(4096)
                    if not piece:break
                    data+=piece
            except ConnectionResetError:pass
        t.join(3);check(not t.is_alive() and len(result)==1,'METER_THREAD')
        closed=False
        try:
            with socket.create_connection(('127.0.0.1',a.port),timeout=.2):pass
        except OSError:closed=True
        check(closed,'LISTENER_STILL_OPEN')
        expected=mode=='good';check((m.MARKER in data)==expected,'MARKER_SCOPE');check(result[0]['served']==int(expected) and result[0]['attempts']==1,'METER_COUNTS')
        check(ledger.status(a.id)==('COMPLETE' if expected else 'FAILED',1,1),'LEDGER_STATE')
        write(work/'result.json',{'mode':mode,'meter':result[0],'marker_received':expected,'listener_closed':closed,'ledger':ledger.status(a.id)})
    finally:s.close()

def subreaper():
    check(sys.platform=='linux','LINUX_REQUIRED');lib=ctypes.CDLL(None,use_errno=True);check(lib.prctl(36,1,0,0,0)==0,'SUBREAPER_REQUIRED')

def group_gone(pgid):
    try:os.killpg(pgid,0);return False
    except ProcessLookupError:return True

def reap(pgid):
    end=time.monotonic()+2
    while time.monotonic()<end:
        try:
            while os.waitpid(-pgid,os.WNOHANG)[0]:pass
        except ChildProcessError:pass
        if group_gone(pgid):return True
        time.sleep(.02)
    return False

def supervise(mode,strict=False):
    check(mode in MODES,'MODE');subreaper();before=read_cgroup() if strict else None
    if strict:verify_os(before)
    with tempfile.TemporaryDirectory(prefix='day04_watchdog_') as td:
        work=pathlib.Path(td);start=time.monotonic();signals=[];p=subprocess.Popen([sys.executable,'-B','-W','error::ResourceWarning','-W','error::DeprecationWarning',str(ROOT/'watchdog.py'),'worker',mode,str(work),str(int(strict))],start_new_session=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            try:_,err=p.communicate(timeout=3 if mode in ('term','kill') else 8)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid,signal.SIGTERM);signals.append('SIGTERM')
                try:_,err=p.communicate(timeout=.4)
                except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);signals.append('SIGKILL');_,err=p.communicate(timeout=2)
        finally:
            if not group_gone(p.pid):
                try:os.killpg(p.pid,signal.SIGKILL)
                except ProcessLookupError:pass
            if p.poll() is None:p.wait(timeout=2)
            p.stderr.close()
            gone=reap(p.pid)
        check(gone,'PROCESS_GROUP_NOT_GONE')
        report={'mode':mode,'exit_code':p.returncode,'signals':signals,'group_gone':gone,'elapsed_ms':round((time.monotonic()-start)*1000),'stderr':err.decode(errors='replace')[:4096],**GATE}
        if mode in ('term','kill'):
            ready=json.loads((work/'ready.json').read_text());check(ready['reserved']==1,'RESERVATION_MISSING');check(p.returncode==(-15 if mode=='term' else -9),'SIGNAL_EXIT');check(signals==(['SIGTERM'] if mode=='term' else ['SIGTERM','SIGKILL']),'SIGNAL_SEQUENCE')
            ledger=r.Ledger(work/'ledger');check(ledger.status(ready['id'])==('CONSUMED',1,1),'CRASH_LEDGER_STATE');ledger.finish(ready['id'],False)
            try:ledger.consume({'approval_id':ready['id'],'max_requests':1},ready['digest'])
            except r.Blocked as e:check(str(e)=='REPLAY','REPLAY_REASON')
            else:raise ValueError('REPLAY_ACCEPTED')
            check(not pathlib.Path('/proc',str(ready['child'])).exists(),'DESCENDANT_REMAINS');report.update(ledger=ledger.status(ready['id']),replay='REJECTED',descendant_gone=True)
        else:
            check(p.returncode==0,'WORKER_FAILED '+report['stderr']);report['fixture']=json.loads((work/'result.json').read_text())
        if strict:
            after=read_cgroup();verify_os(after);check(before['path']==after['path'],'CGROUP_CHANGED');report.update(os_before=before,os_after=after,pid_os_enforcement='OBSERVED_384')
        else:report['pid_os_enforcement']='NOT_VERIFIED'
        return report

def main():
    if len(sys.argv)==5 and sys.argv[1]=='worker':worker(sys.argv[2],pathlib.Path(sys.argv[3]),sys.argv[4]=='1');return 0
    if len(sys.argv)==3 and sys.argv[1]=='local':print(json.dumps(supervise(sys.argv[2]),sort_keys=True));return 0
    if sys.argv[1:]==['isolated']:
        verify_os(read_cgroup());print(json.dumps({'classification':'ISOLATED_REFERENCE_ONLY','cases':[supervise(x,True) for x in MODES],**GATE},sort_keys=True));return 0
    print('BLOCKED: NO SCANNER ADMISSION');return 4
if __name__=='__main__':
    try:raise SystemExit(main())
    except (ValueError,OSError,subprocess.SubprocessError) as e:print('BLOCKED:',e,file=sys.stderr);raise SystemExit(4)
