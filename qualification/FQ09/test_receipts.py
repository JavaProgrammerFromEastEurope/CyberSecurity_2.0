import unittest,tempfile,sqlite3,os,signal,multiprocessing,concurrent.futures
from contextlib import closing
import test_replay
from receipts import consume
from replay import message

def child(path,args,phase,pipe):
 def hook(p):
  if p==phase:
   pipe.send(p); signal.pause()
 consume(path,args,boundary=hook)

class Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=self.tmp.name+'/ledger.db';t=test_replay.Tests();t.setUp();self.a=t.a;self.k=t.k
 def runit(self,**kw):return consume(self.path,self.a,**kw)
 def count(self):
  with closing(sqlite3.connect(self.path)) as c:return c.execute('SELECT count(*) FROM receipts').fetchone()[0]
 def test_valid(self):self.assertEqual(self.runit()['consumption'],'LOCAL_SQLITE_COMMITTED');self.assertEqual(self.count(),1)
 def test_idempotent(self):self.assertEqual(self.runit(),self.runit());self.assertEqual(self.count(),1)
 def test_production(self):
  with self.assertRaises(ValueError):self.runit(mode='PRODUCTION')
  self.assertFalse(os.path.exists(self.path))
 def test_trust(self):
  r=self.runit();self.assertEqual(r['protected_storage'],'NOT_ESTABLISHED');self.assertEqual(r['production'],'BLOCKED/NO-GO');self.assertEqual(r['replay_resistance'],'NOT_ESTABLISHED')
 def test_invalid(self):
  with self.assertRaises(ValueError):consume(self.path,{**self.a,'signature':b'x'*64})
  self.assertFalse(os.path.exists(self.path))
 def test_conflict(self):
  self.runit();from replay import digest,registry_bytes
  c=(b'a'*32,);p=digest(registry_bytes(c));a={**self.a,'consumed':c,'registry_pin':p,'signature':self.k.sign(message(self.a['identifier'],self.a['rollback_args']['checkpoint_pin'],p))}
  with self.assertRaisesRegex(ValueError,'conflict'):consume(self.path,a)
  self.assertEqual(self.count(),1)
 def test_corruption(self):
  self.runit()
  with closing(sqlite3.connect(self.path)) as c:c.execute("UPDATE receipts SET digest='bad'");c.commit()
  with self.assertRaises(ValueError):self.runit()
 def test_concurrent(self):
  with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:r=list(pool.map(lambda _:self.runit(),range(16)))
  self.assertTrue(all(x==r[0] for x in r));self.assertEqual(self.count(),1)
 def crash(self,phase,expected):
  ctx=multiprocessing.get_context('spawn');a,b=ctx.Pipe(False);p=ctx.Process(target=child,args=(self.path,self.a,phase,b));p.start();b.close()
  try:
   self.assertTrue(a.poll(15));self.assertEqual(a.recv(),phase);os.kill(p.pid,signal.SIGKILL);p.join(15);self.assertEqual(p.exitcode,-signal.SIGKILL);self.assertEqual(self.count(),expected);self.runit();self.assertEqual(self.count(),1)
  finally:
   if p.is_alive():p.kill();p.join()
   a.close();p.close()
 def test_crash_before(self):self.crash('before_commit',0)
 def test_crash_after(self):self.crash('after_commit',1)
if __name__=='__main__':unittest.main(verbosity=2)
