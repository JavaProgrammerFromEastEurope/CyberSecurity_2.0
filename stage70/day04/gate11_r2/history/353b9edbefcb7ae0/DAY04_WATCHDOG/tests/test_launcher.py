import copy,json,unittest
import launcher as l
class LauncherTests(unittest.TestCase):
 def sample(self):
  unit='day04-watchdog-test.service';os={'pids_max':'384','pids_current':2,'pids_peak':10,'pids_events':{'max':0},'interfaces':['lo'],'ipv4_routes':[],'no_new_privs':'1','path':'/user.slice/'+unit}
  cases=[]
  for mode in l.MODES:
   x={'mode':mode,'group_gone':True,'pid_os_enforcement':'OBSERVED_384','stderr':'','os_before':copy.deepcopy(os),'os_after':copy.deepcopy(os),**l.GATE}
   if mode in ('term','kill'):x.update(exit_code=-15 if mode=='term' else -9,signals=['SIGTERM'] if mode=='term' else ['SIGTERM','SIGKILL'],ledger=['FAILED',1,1],replay='REJECTED',descendant_gone=True)
   else:
    good=mode=='good';x.update(exit_code=0,fixture={'marker_received':good,'listener_closed':True,'ledger':['COMPLETE' if good else 'FAILED',1,1],'meter':{'attempts':1,'served':int(good)}})
   cases.append(x)
  return {'source_sha256':{'fixture':'pin'},'unit':unit,'unit_absent_or_inactive':True,'cgroup_absent':True,'service':{'exit_code':0}}, {'classification':'ISOLATED_REFERENCE_ONLY','cases':cases,**l.GATE}
 def classify(self,d,v,code=0):
  d['service']['stdout']=json.dumps(v);return l.classify(code,json.dumps(d),{'fixture':'pin'})
 def test_valid(self):
  d,v=self.sample();self.assertEqual(self.classify(d,v)['production'],'BLOCKED/NO-GO')
 def test_remote_nonzero(self):
  d,v=self.sample()
  with self.assertRaises(ValueError):self.classify(d,v,4)
 def test_cleanup_missing(self):
  d,v=self.sample();d['cgroup_absent']=False
  with self.assertRaises(ValueError):self.classify(d,v)
 def test_wrong_pid(self):
  d,v=self.sample();v['cases'][0]['os_after']['pids_max']='max'
  with self.assertRaises(ValueError):self.classify(d,v)
 def test_scope(self):
  d,v=self.sample();v['cases'][1]['fixture']['marker_received']=True
  with self.assertRaises(ValueError):self.classify(d,v)
 def test_kill_missing(self):
  d,v=self.sample();v['cases'][-1]['descendant_gone']=False
  with self.assertRaises(ValueError):self.classify(d,v)
 def test_gates(self):
  d,v=self.sample();v['day03_matrix']='12/12'
  with self.assertRaises(ValueError):self.classify(d,v)
 def test_replay(self):
  d,v=self.sample();v['cases'][-1]['replay']='ACCEPTED'
  with self.assertRaises(ValueError):self.classify(d,v)
