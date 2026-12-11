import copy,json,pathlib,subprocess,unittest,sys,os,tempfile
from unittest.mock import patch
import launcher,remote,receipt
ROOT=pathlib.Path(__file__).resolve().parents[1]
NAME='day04-marker-'+'a'*32
CID='b'*64
WORK=pathlib.Path('/tmp/day04_marker_test/lab')

def inspection(status='created'):
    return {'Id':CID,'Name':'/'+NAME,'Image':remote.IMAGE,'Config':{'Image':remote.IMAGE,'User':'101:101','Entrypoint':['/bin/sh'],'Cmd':['/lab/container.sh'],'Labels':{remote.LABEL:NAME}},'HostConfig':{'NetworkMode':'none','CgroupnsMode':'private','PidsLimit':384,'ReadonlyRootfs':True,'Privileged':False,'CapDrop':['ALL'],'SecurityOpt':['no-new-privileges=true'],'Memory':805306368,'MemorySwap':805306368,'NanoCpus':1000000000,'Tmpfs':{'/tmp':'rw,noexec,nosuid,nodev,size=128m,mode=1777'}},'Mounts':[{'Type':'bind','Source':str(WORK),'Destination':'/lab','RW':False}],'State':{'Status':status,'Running':False,'OOMKilled':False,'ExitCode':0}}
def protocol(**overrides):
    row={'template-id':'day04-reference-marker','info':{'severity':'info'},'type':'http','matched-at':receipt.FIXTURE,'matcher-status':True};row.update(overrides)
    return 'CONFINEMENT=lo;uid101;seccomp2;nnp1;cap0;pid384\nNUCLEI_EXIT=0\nBEGIN_JSONL\n'+json.dumps(row)+'\n\nEND_JSONL\nBEGIN_ACCESS\nGET / 200\n\nEND_ACCESS\nPID_MAX=384\nPID_PEAK=24\nPID_DENIALS=0\nOOM=0\nOOM_KILL=0\nINTERFACES=lo\n'
def cmd(out=''):return {'code':0,'out':out,'err':''}
def report():
    return {'classification':'FIXED_MARKER_DIAGNOSTIC_ONLY','active_scan':'NOT_RUN','general_scanner_admission':'BLOCKED','lab_admission':'BLOCKED','day03_matrix':'1/12','production':'BLOCKED/NO-GO','stage71':'NOT_OPENED','day05':'NOT_OPENED','marker_runtime':'EXIT_ZERO_UNVALIDATED','cleanup':'POINT_IN_TIME_ABSENCE','source_identity':'REMOTE_SELF_REPORT','binary_sha256':remote.BIN,'template_sha256':remote.PINS['marker.yaml'],'image':remote.IMAGE,'architecture':'aarch64','run_id':NAME,'commands':{'running_before':cmd(),'stale_before':cmd(),'running_after':cmd(),'cgroup':cmd('2\n'),'image':cmd(json.dumps([{'Id':remote.IMAGE,'Os':'linux','Architecture':'arm64'}])),'create':cmd(CID+'\n'),'before':cmd(json.dumps([inspection()])),'execute':cmd(protocol()),'after':cmd(json.dumps([inspection('exited')])),'owned':cmd(CID+'\n'),'remove':cmd(CID+'\n'),'owned_after':cmd(),'id_after':cmd()}}

class Policy(unittest.TestCase):
    def test_exact(self):self.assertEqual(remote.inspect_policy(inspection(),NAME,WORK)['pid_limit'],384)
    def test_host_mutations(self):
        for k,v in [('NetworkMode','bridge'),('CgroupnsMode','host'),('PidsLimit',256),('PidsLimit',320),('ReadonlyRootfs',False),('Privileged',True),('PidMode','host'),('IpcMode','host'),('PortBindings',{'x':1}),('PublishAllPorts',True),('CapAdd',['NET_ADMIN']),('CapDrop',[]),('SecurityOpt',[]),('Memory',0),('MemorySwap',-1),('NanoCpus',0),('Tmpfs',{}),('Binds',['/etc:/etc']),('Devices',[{}])]:
            with self.subTest(k=k,v=v):
                x=inspection();x['HostConfig'][k]=v
                with self.assertRaises(ValueError):remote.inspect_policy(x,NAME,WORK)
    def test_mount_mutations(self):
        for k,v in [('RW',True),('Source','/etc'),('Destination','/x'),('Type','volume')]:
            with self.subTest(k=k):
                x=inspection();x['Mounts'][0][k]=v
                with self.assertRaises(ValueError):remote.inspect_policy(x,NAME,WORK)
    def test_extra_mount(self):
        x=inspection();x['Mounts'].append({'Type':'volume','Destination':'/x'})
        with self.assertRaises(ValueError):remote.inspect_policy(x,NAME,WORK)
    def test_image(self):
        x=inspection();x['Image']='other'
        with self.assertRaises(ValueError):remote.inspect_policy(x,NAME,WORK)
    def test_user(self):
        x=inspection();x['Config']['User']='0'
        with self.assertRaises(ValueError):remote.inspect_policy(x,NAME,WORK)
    def test_command_fixed(self):
        a=remote.create_args(NAME,WORK)
        for x in ('--pull=never','--network=none','--pids-limit=384','--read-only','--cap-drop=ALL','--user=101:101',remote.IMAGE):self.assertIn(x,a)
        self.assertNotIn('--privileged',a);self.assertNotIn('--publish',a)
    def test_real_lock_exclusion(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'lock';fd=remote.acquire_lock(p)
            try:
                with self.assertRaises(BlockingIOError):remote.acquire_lock(p)
            finally:os.close(fd)
            os.close(remote.acquire_lock(p))
    def test_lock_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'lock';p.symlink_to('/dev/null')
            with self.assertRaises(OSError):remote.acquire_lock(p)
    def test_shell_syntax(self):self.assertEqual(subprocess.run(['/bin/sh','-n',str(ROOT/'container.sh')],capture_output=True).returncode,0)
    def test_fixed_payload(self):
        f={k:(ROOT/k).read_bytes() for k in remote.PINS};p=launcher.payload(f);compile(p,'payload','exec');f['marker.yaml']+=b'bad'
        with self.assertRaises(ValueError):launcher.payload(f)
    def test_arch_fail(self):
        with patch.object(remote.platform,'machine',return_value='x86_64'),patch.object(remote,'docker') as d:
            r,code=remote.run({});self.assertEqual(code,4);d.assert_not_called();self.assertEqual(r['lab_admission'],'BLOCKED')
    def test_pin_fail(self):
        with patch.object(remote.platform,'machine',return_value='aarch64'),patch.object(remote.platform,'system',return_value='Linux'),patch.object(remote.os,'geteuid',return_value=1000),patch.object(remote,'docker') as d:
            r,code=remote.run({});self.assertEqual(code,4);d.assert_not_called();self.assertEqual(r['reason'],'PAYLOAD_PIN')

class Result(unittest.TestCase):
    def test_good(self):
        r=launcher.parse_execution(protocol());self.assertEqual(r['findings'],[]);self.assertEqual(r['fixture_requests'],1);self.assertEqual(r['pid_peak'],24)
    def test_protocol_mutations(self):
        for a,b in [('PID_MAX=384','PID_MAX=256'),('PID_PEAK=24','PID_PEAK=385'),('PID_DENIALS=0','PID_DENIALS=1'),('OOM=0','OOM=1'),('OOM_KILL=0','OOM_KILL=1'),('INTERFACES=lo','INTERFACES=eth0'),('GET / 200','GET / 200\nGET / 200'),('GET / 200','POST / 200'),('GET / 200','GET /bad 200'),('NUCLEI_EXIT=0','NUCLEI_EXIT=124'),('seccomp2','seccomp0'),('nnp1','nnp0'),('BEGIN_JSONL','BEGIN_JSONL\nextra')]:
            with self.subTest(a=a,b=b),self.assertRaises(ValueError):launcher.parse_execution(protocol().replace(a,b))
    def test_row_mutations(self):
        for k,v in [('template-id','wrong'),('info',{'severity':'high'}),('type','dns'),('matched-at','http://192.0.2.1/'),('matcher-status',False),('matcher-status',1),('interaction',{'x':1}),('is_fuzzing_result',True),('error','x')]:
            with self.subTest(k=k),self.assertRaises(ValueError):launcher.parse_execution(protocol(**{k:v}))
    def test_duplicate(self):
        with self.assertRaises(ValueError):launcher.parse_execution(protocol().replace('{"template-id"','{"type":"http","template-id"'))
    def test_report_good(self):self.assertEqual(launcher.classify(0,json.dumps(report()))['findings'],[])
    def test_exit_fail(self):
        with self.assertRaises(ValueError):launcher.classify(4,json.dumps(report()))
    def test_report_mutations(self):
        for k,v in [('production','GO'),('lab_admission','PASS'),('day03_matrix','12/12'),('general_scanner_admission','PASS'),('cleanup','UNVERIFIED'),('stage71','OPENED'),('source_identity','ATTESTED')]:
            with self.subTest(k=k):
                r=report();r[k]=v
                with self.assertRaises(ValueError):launcher.classify(0,json.dumps(r))
    def test_cleanup_missing(self):
        r=report();del r['commands']['id_after']
        with self.assertRaises(ValueError):launcher.classify(0,json.dumps(r))
    def test_residual(self):
        r=report();r['commands']['owned_after']['out']=CID
        with self.assertRaises(ValueError):launcher.classify(0,json.dumps(r))
    def test_cleanup_failed(self):
        r=report();r['commands']['remove']['code']=1
        with self.assertRaises(ValueError):launcher.classify(0,json.dumps(r))
    def test_cleanup_false_bool(self):
        r=report();r['commands']['remove']['code']=False
        with self.assertRaises(ValueError):launcher.classify(0,json.dumps(r))
    def test_other_running(self):
        r=report();r['commands']['running_before']['out']=CID
        with self.assertRaises(ValueError):launcher.classify(0,json.dumps(r))
    def test_oom_state(self):
        r=report();x=inspection('exited');x['State']['OOMKilled']=True;r['commands']['after']['out']=json.dumps([x])
        with self.assertRaises(ValueError):launcher.classify(0,json.dumps(r))
    def test_other_image(self):
        r=report();r['commands']['image']['out']=json.dumps([{'Id':'wrong','Os':'linux','Architecture':'arm64'}])
        with self.assertRaises(ValueError):launcher.classify(0,json.dumps(r))
    def test_report_empty(self):
        with self.assertRaises(ValueError):launcher.classify(0,'{}')
    def test_report_invalid_json(self):
        with self.assertRaises(ValueError):launcher.classify(0,'no')


class Lifecycle(unittest.TestCase):
    def run_mock(self, fault=None):
        files={k:(ROOT/k).read_bytes() for k in remote.PINS}; calls=[]; state={'name':None,'work':None,'owned':False}
        def docker(args,timeout=15):
            calls.append(args[:]);op=args[0]
            if op=='ps':
                if '--filter' in args:return cmd(CID+'\n' if state['owned'] else '')
                return cmd(CID+'\n' if fault=='busy' else '')
            if op=='info':return cmd('2\n')
            if op=='image':return cmd(json.dumps([{'Id':remote.IMAGE,'Os':'linux','Architecture':'arm64'}]))
            if op=='create':
                state['name']=args[args.index('--name')+1]; state['work']=args[args.index('--mount')+1].split('src=')[1].split(',')[0];state['owned']=True
                if fault=='create_timeout':return {'code':124,'out':'','err':'timeout'}
                return cmd(CID+'\n')
            if op=='inspect':
                x=inspection('exited' if any(a[0]=='start' for a in calls) else 'created');x['Name']='/'+state['name'];x['Config']['Labels'][remote.LABEL]=state['name'];x['Mounts'][0]['Source']=state['work']
                if fault=='bad_network':x['HostConfig']['NetworkMode']='bridge'
                if fault=='bad_exit' and x['State']['Status']=='exited':x['State']['ExitCode']=4
                return cmd(json.dumps([x]))
            if op=='start':return {'code':124,'out':'','err':'timeout'} if fault=='start_timeout' else cmd(protocol())
            if op=='rm':
                if fault=='cleanup':return {'code':1,'out':'','err':'denied'}
                state['owned']=False;return cmd(CID+'\n')
            raise AssertionError(args)
        with patch.object(remote.platform,'machine',return_value='aarch64'),patch.object(remote.platform,'system',return_value='Linux'),patch.object(remote.os,'geteuid',return_value=1000),patch.object(remote,'acquire_lock',side_effect=lambda p:os.open('/dev/null',os.O_RDONLY)),patch.object(remote,'checked_file',return_value=b'fake'),patch.object(remote,'docker',side_effect=docker):
            r,code=remote.run(files)
        return r,code,calls
    def test_success_mock(self):
        r,c,calls=self.run_mock();self.assertEqual(c,0);self.assertEqual(launcher.classify(c,json.dumps(r))['findings'],[])
    def test_busy(self):
        r,c,calls=self.run_mock('busy');self.assertEqual(c,4);self.assertFalse(any(a[0]=='create' for a in calls))
    def test_create_timeout_cleanup(self):
        r,c,calls=self.run_mock('create_timeout');self.assertEqual(c,4);self.assertEqual(r['cleanup'],'POINT_IN_TIME_ABSENCE');self.assertFalse(any(a[0]=='start' for a in calls))
    def test_bad_network_before_start(self):
        r,c,calls=self.run_mock('bad_network');self.assertEqual(c,4);self.assertEqual(r['cleanup'],'POINT_IN_TIME_ABSENCE');self.assertFalse(any(a[0]=='start' for a in calls))
    def test_start_timeout_cleanup(self):
        r,c,calls=self.run_mock('start_timeout');self.assertEqual(c,4);self.assertEqual(r['cleanup'],'POINT_IN_TIME_ABSENCE')
    def test_nonzero_cleanup(self):
        r,c,calls=self.run_mock('bad_exit');self.assertEqual(c,4);self.assertEqual(r['cleanup'],'POINT_IN_TIME_ABSENCE')
    def test_cleanup_failure(self):
        r,c,calls=self.run_mock('cleanup');self.assertEqual(c,4);self.assertEqual(r['cleanup'],'UNVERIFIED')

if __name__=='__main__':unittest.main()
