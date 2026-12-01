"""Bounded read-only Ubuntu host process snapshots. Never probes/creates a WebDriver session."""
import os,threading,time

class R13ProcessObserver:
    def __init__(self):
        self._stop=threading.Event();self._worker=None;self.samples=[];self.errors=[]
        self._started=time.monotonic();self._last={};self._max=320;self._cgroup=None
    def begin(self):
        self._worker=threading.Thread(target=self._loop,name='r13-firefox-readonly',daemon=True)
        self._worker.start();return self
    def _loop(self):
        for _ in range(self._max):
            if self._stop.is_set():break
            try:
                current={}
                r11=globals().get('_R11_ACTIVE_PROBE')
                base=getattr(r11,'path',None)
                if base is None:raise ValueError('R13_VERIFIED_R11_CGROUP_NOT_AVAILABLE')
                rel='/'+str(base.relative_to('/sys/fs/cgroup')).lstrip('/')
                if rel=='/':raise ValueError('R13_ROOT_CGROUP_UNVERIFIED')
                if self._cgroup is None:self._cgroup=rel
                if rel!=self._cgroup:raise ValueError('R13_CGROUP_CHANGED')
                for name in os.listdir('/proc'):
                    if not name.isdecimal():continue
                    try:
                        with open('/proc/'+name+'/comm','rb') as f:comm=f.read(96).decode('utf-8','replace').strip()
                        if comm not in ('firefox','firefox-esr','geckodriver','Web Content','Isolated Web Co','Socket Process','Privileged Cont'):continue
                        with open('/proc/'+name+'/cgroup','rb') as f:groups=f.read(8192).decode('ascii','strict').splitlines()
                        if not any(line.startswith('0::') and (line[3:]==rel or line[3:].startswith(rel.rstrip('/')+'/')) for line in groups):continue
                        with open('/proc/'+name+'/stat','rb') as f:raw=f.read(4096)
                        # /proc/pid/stat: find final right parenthesis, field 22 is index 19 post-comm
                        parts=raw.rsplit(b') ',1)[1].split()
                        start=int(parts[19]);state=parts[0].decode('ascii','replace')
                        current[name]={'comm':comm,'state':state,'start_ticks':start}
                    except (FileNotFoundError,PermissionError,ProcessLookupError,ValueError,IndexError):continue
                appeared=sorted(set(current)-set(self._last),key=int)
                disappeared=sorted(set(self._last)-set(current),key=int)
                self.samples.append({'monotonic_ms':int((time.monotonic()-self._started)*1000),
                    'phase':getattr(r11,'phase','UNKNOWN'), 'firefox_count':sum(v['comm'].startswith('firefox') for v in current.values()),
                    'geckodriver_count':sum(v['comm']=='geckodriver' for v in current.values()),
                    'appeared_pids':appeared[:32], 'disappeared_pids':disappeared[:32],
                    'processes':current})
                self._last=current
            except (OSError,ValueError,RuntimeError) as e:
                self.errors.append(type(e).__name__)
            if self._stop.wait(1.0):break
    def finish(self):
        self._stop.set()
        if self._worker:self._worker.join(timeout=3)
        return {'schema':'stage70-r13-firefox-geckodriver-process-observation-v1',
                'status':'OBSERVATIONS_NOT_CAUSAL_PROOF' if self.samples and not self.errors else 'UNVERIFIED',
                'collection':'UBUNTU_HOST_PROC_CGROUP_V2_SCOPED_READONLY_NO_SESSION_CREATION',
                'sample_count':len(self.samples),'samples':self.samples,'errors':self.errors,
                'causality':'NOT_PROVEN','production':'BLOCKED/NO-GO'}
