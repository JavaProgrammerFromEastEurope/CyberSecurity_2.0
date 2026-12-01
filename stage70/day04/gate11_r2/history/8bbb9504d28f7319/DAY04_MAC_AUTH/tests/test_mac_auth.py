import errno,json,os,pathlib,socket,subprocess,sys,tempfile,time,unittest,sqlite3
import authority as a,probe,remote
P=pathlib.Path;ROOT=P(__file__).resolve().parents[1];TOKEN='a'*64
class LedgerTests(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.p=P(self.tmp.name)/'ledger.sqlite';self.ledger=a.Ledger(self.p)
 def tearDown(self):self.ledger.close();self.tmp.cleanup()
 def test_valid(self):self.assertEqual(a.decide({'op':'REFERENCE_ONLY','token':TOKEN},123,456,TOKEN,self.ledger),'REFERENCE_CONSUMED')
 def test_replay(self):self.assertTrue(self.ledger.consume(TOKEN,123));self.assertFalse(self.ledger.consume(TOKEN,123))
 def test_restart(self):self.assertTrue(self.ledger.consume(TOKEN,123));self.ledger.close();self.ledger=a.Ledger(self.p);self.assertFalse(self.ledger.consume(TOKEN,123));self.assertEqual(self.ledger.count(),1)
 def test_scanner_denial(self):
  for op in ('ZAP_START','ACTIVE_SCAN','NUCLEI','resume','legacy'):self.assertEqual(a.decide({'op':op,'token':TOKEN},123,456,TOKEN,self.ledger),'DENY_OPERATION')
  self.assertEqual(self.ledger.count(),0)
 def test_root_denial(self):self.assertEqual(a.decide({'op':'REFERENCE_ONLY','token':TOKEN},0,456,TOKEN,self.ledger),'DENY_PEER')
 def test_same_uid_denial(self):self.assertEqual(a.decide({'op':'REFERENCE_ONLY','token':TOKEN},456,456,TOKEN,self.ledger),'DENY_PEER')
 def test_wrong_token(self):self.assertEqual(a.decide({'op':'REFERENCE_ONLY','token':'b'*64},123,456,TOKEN,self.ledger),'DENY_TOKEN')
 def test_invalid_schema(self):self.assertEqual(a.decide({'op':'REFERENCE_ONLY','token':TOKEN,'uid':456},123,456,TOKEN,self.ledger),'DENY_SCHEMA')
 def test_dir_mode(self):self.p.parent.chmod(0o755);self.assertRaises(ValueError,a.Ledger,self.p);self.p.parent.chmod(0o700)
 def test_file_mode(self):self.p.chmod(0o644);self.assertRaises(ValueError,a.Ledger,self.p);self.p.chmod(0o600)
 def test_link(self):q=self.p.parent/'link';q.symlink_to(self.p);self.assertRaises(ValueError,a.Ledger,q)
 def test_hardlink(self):q=self.p.parent/'link';q.hardlink_to(self.p);self.assertRaises(ValueError,a.Ledger,q)
class RealUID(unittest.TestCase):
 def test_real_two_uid_and_dac(self):
  if os.geteuid()!=0:self.fail('ROOT_REQUIRED_FOR_LOCAL_UID_TEST')
  with tempfile.TemporaryDirectory() as td:
   d=P(td);d.chmod(0o755);priv=d/'private';priv.mkdir(mode=0o700);os.chown(priv,1,1);pub=d/'public';pub.mkdir(mode=0o755);os.chown(pub,1,1)
   # Copy exact authority to accessible test directory; no account changes.
   script=d/'authority.py';script.write_bytes((ROOT/'authority.py').read_bytes());script.chmod(0o444);token=d/'token';token.write_text(TOKEN);token.chmod(0o444);db=priv/'ledger.sqlite';path=pub/'s'
   p=subprocess.Popen([sys.executable,'-B',str(script),str(path),str(db),str(token)],user=1,group=1,extra_groups=[],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
   try:
    for _ in range(100):
     if path.is_socket():break
     if p.poll() is not None:self.fail('AUTHORITY_EARLY_EXIT')
     time.sleep(.02)
    else:self.fail('AUTHORITY_NOT_READY')
    code='''import sys,json,os,errno;sys.path.insert(0,sys.argv[1]);import authority as a
p,db,t=sys.argv[2:];out=[]
for f in (os.O_RDONLY,os.O_WRONLY):
 try:fd=os.open(db,f);os.close(fd);raise AssertionError('ledger accessible')
 except PermissionError as e:out.append(e.errno)
r=[a.ask(p,op,token) for op,token in [('REFERENCE_ONLY','b'*64),('ZAP_START',t),('REFERENCE_ONLY',t),('REFERENCE_ONLY',t),('ACTIVE_SCAN',t)]]
print(json.dumps({'uid':os.geteuid(),'dac':out,'rows':r}))'''
    q=subprocess.run([sys.executable,'-B','-c',code,str(d),str(path),str(db),TOKEN],user=65534,group=65534,extra_groups=[],capture_output=True,timeout=15,check=True);v=json.loads(q.stdout);out,err=p.communicate(timeout=10);self.assertEqual(p.returncode,0,err);r=json.loads(out);self.assertEqual(v['uid'],65534);self.assertEqual(v['dac'],[errno.EACCES]*2);self.assertEqual(r['authority_uid'],1);self.assertEqual(r['rows'],[{'uid':65534,'decision':x} for x in probe.EXPECTED]);self.assertEqual(r['ledger_count'],1)
    print('REAL_UID_EVIDENCE='+json.dumps({'worker':v,'authority':r},sort_keys=True),flush=True)
   finally:
    if p.poll() is None:p.kill();p.wait()
    p.stdout.close();p.stderr.close()
class Policy(unittest.TestCase):
 def sample(self):return {'uid':1000,'namespace':'n','profile':'test (enforce)','interfaces':['lo'],'pids_max':'384','nnp':'1','seccomp':'2','caps':'0','bounding':'0','ipv4':'header\n','ipv6':'','pids_events':'max 0','memory_events':'oom 0\noom_kill 0'}
 def test_policy(self):probe.verify(self.sample(),'test','host')
 def test_invalid_policy(self):
  for k,v in [('uid',0),('namespace','host'),('profile','unconfined'),('interfaces',['lo','eth0']),('pids_max','max'),('nnp','0'),('seccomp','0'),('caps','1'),('bounding','1'),('ipv4','header\neth0 x'),('ipv6','x eth0'),('pids_events','max 1'),('memory_events','oom 1\noom_kill 0')]:
   with self.subTest(k=k):s=self.sample();s[k]=v;self.assertRaises(ValueError,probe.verify,s,'test','host')
 def test_unit(self):
  p=remote.properties('test');self.assertIn('--property=DynamicUser=yes',p);self.assertIn('--property=TasksMax=384',p);self.assertIn('--property=RestrictAddressFamilies=AF_UNIX',p);self.assertIn('--property=InaccessiblePaths=-/run/docker.sock',p);self.assertIn('--property=RuntimeMaxSec=45s',p)
 def test_no_active(self):self.assertEqual(a.GATE['active_scan'],'NOT_RUN');self.assertEqual(a.GATE['scanner_starts'],0)
class Receipt(unittest.TestCase):
 def sample(self):
  import launcher
  tag='a'*32;stem='day04-ma-'+tag;au=stem+'-auth';wo=stem+'-worker';s=Policy().sample();s.update(profile=stem+' (enforce)',uid=123,cgroup='/system.slice/'+wo+'.service');ap=dict(s,uid=456,cgroup='/system.slice/'+au+'.service');w={'worker_uid':123,'authority_uid':456,'decisions':probe.EXPECTED,'mac_errno':13,'ledger_read_errno':13,'ledger_write_errno':13,'api_socket_errno':97,'docker_paths':{'/run/docker.sock':13,'/var/run/docker.sock':13},**a.GATE};auth={'authority_uid':456,'ledger_count':1,'rows':[{'uid':123,'decision':v} for v in probe.EXPECTED],**a.GATE};success='Finished with result: success';r={**a.GATE,'tag':tag,'source_pins':{},'sudo_exit_code':0,'marker_stat':'0:0:444','profile_text':remote.profile_text(stem,P('/run')/stem),'profile_loaded':True,'profile_absent':True,'host_namespace':'host','worker_command':remote.properties(wo)+['--property=AppArmorProfile='+stem],'authority_command':remote.properties(au)+['--property=AppArmorProfile='+stem],'worker':{'exit_code':0,'stderr':success,'stdout':'\n'.join(json.dumps(x) for x in [{'preflight':s},{'postflight':s},{'result':w}])},'authority_exit_code':0,'authority.stderr':success,'authority.stdout':'\n'.join(json.dumps(x) for x in [{'authority_preflight':ap},auth]),'cgroup_absent':{wo:True,au:True},'profile_remove':{'exit_code':0},'staging_remove':{'exit_code':0},'cleanup':[{'unit':n,'state':{'stdout':'LoadState=not-found\nActiveState=inactive\nSubState=dead\n'}} for n in (wo,au)]};return launcher,tag,r
 def test_receipt(self):l,t,r=self.sample();self.assertEqual(l.classify(0,r,{},t)['authority_denials'],4)
 def test_no_profile(self):l,t,r=self.sample();r['profile_absent']=False;self.assertRaises(ValueError,l.classify,0,r,{},t)
 def test_bad_cleanup(self):l,t,r=self.sample();r['cgroup_absent']={};self.assertRaises(ValueError,l.classify,0,r,{},t)
 def test_ssh_failure(self):l,t,r=self.sample();self.assertRaises(ValueError,l.classify,4,r,{},t)
 def test_same_uid(self):l,t,r=self.sample();v=[json.loads(x) for x in r['authority.stdout'].splitlines()];v[0]['authority_preflight']['uid']=123;v[1]['authority_uid']=123;r['authority.stdout']='\n'.join(map(json.dumps,v));self.assertRaises(ValueError,l.classify,0,r,{},t)
