import unittest, tempfile, os, json, hashlib, shutil, sqlite3, threading, urllib.request, urllib.error, io, dataclasses
from pathlib import Path
from contextlib import redirect_stdout, closing
from unittest.mock import patch
from http.server import ThreadingHTTPServer
import test_replay
from receipts import consume
from chain import inspect
from cybersec import api, cli, reports, dashboard
from cybersec.fq09_product import review_configured

def encode(x):
 if dataclasses.is_dataclass(x): return encode(dataclasses.asdict(x))
 if isinstance(x,bytes): return {'hex':x.hex()}
 if isinstance(x,dict): return {k:encode(v) for k,v in x.items()}
 if isinstance(x,(tuple,list)): return [encode(v) for v in x]
 return x
class Product(unittest.TestCase):
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name);self.db=self.root/'ledger';self.bundle=self.root/'bundle';r=test_replay.Tests();r.setUp();self.args=r.a;consume(self.db,self.args)
  with closing(sqlite3.connect(self.db)) as c: head=inspect(c)
  self.obj={'schema':'FQ09-PRODUCT/1','replay':encode(self.args),'head':list(head)}
  env=patch.dict(os.environ,{'CYBERSEC_FQ09_LEDGER':str(self.db),'CYBERSEC_FQ09_BUNDLE':str(self.bundle)});env.start();self.addCleanup(env.stop);self.save();self.before=self.db.read_bytes()
 def save(self):
  raw=json.dumps(self.obj).encode();self.bundle.write_bytes(raw);os.environ['CYBERSEC_FQ09_BUNDLE_SHA256']=hashlib.sha256(raw).hexdigest()
 def test_valid(self):
  r=review_configured();self.assertEqual(r['result'],'PASS');self.assertEqual(r['verification']['consumption'],'NOT_PERFORMED');self.assertEqual(r['chain']['anchor'],'NOT_ESTABLISHED');self.assertEqual(r['production'],'BLOCKED/NO-GO')
 def test_cli(self):
  with redirect_stdout(io.StringIO()) as out: self.assertEqual(cli.main(['fq09-review']),0)
  self.assertEqual(json.loads(out.getvalue())['result'],'PASS');self.assertEqual(self.db.read_bytes(),self.before)
 def test_report(self):
  html=reports.render_html_report({});self.assertIn('FQ09 offline qualification',html);self.assertIn('BLOCKED/NO-GO',html);self.assertIn('NOT_ESTABLISHED',html);self.assertEqual(self.db.read_bytes(),self.before)
 def test_dashboard(self):
  html=dashboard.dashboard_bytes().decode();self.assertIn("api('/api/v1/fq09/review')",html);self.assertIn('out.textContent=JSON.stringify',html)
 def test_api(self):
  server=ThreadingHTTPServer(('127.0.0.1',0),api.make_handler(None,'test-token'));thread=threading.Thread(target=server.serve_forever);thread.start()
  try:
   url=f'http://127.0.0.1:{server.server_port}/api/v1/fq09/review'
   with urllib.request.urlopen(urllib.request.Request(url,headers={'Authorization':'Bearer test-token'}),timeout=5) as r:self.assertEqual(json.load(r)['result'],'PASS')
   with self.assertRaises(urllib.error.HTTPError) as e:urllib.request.urlopen(url,timeout=5)
   self.assertEqual(e.exception.code,401);e.exception.close()
  finally:server.shutdown();thread.join();server.server_close()
  self.assertEqual(self.db.read_bytes(),self.before)
 def test_signature(self):
  self.obj['replay']['signature']={'hex':'00'*64};self.save();self.assertEqual(review_configured()['result'],'DENIED')
 def test_production(self):
  self.obj['replay']['mode']='PRODUCTION';self.save();self.assertEqual(review_configured()['result'],'DENIED')
 def test_schema(self):
  self.obj['extra']=1;self.save();self.assertEqual(review_configured()['result'],'DENIED')
 def test_pin(self):
  self.bundle.write_bytes(b'{}');self.assertEqual(review_configured()['result'],'DENIED')
 def test_rollback(self):
  old=self.root/'old';shutil.copyfile(self.db,old);from replay import message
  i=b'z'*32;a={**self.args,'identifier':i};# obtain second signed request using original fixture key not retained; use empty valid prior database instead
  with closing(sqlite3.connect(old)) as c:c.execute('DELETE FROM receipt_chain');c.execute('DELETE FROM receipts');c.commit()
  shutil.copyfile(old,self.db);self.assertEqual(review_configured()['result'],'DENIED')
 def test_no_create(self):
  self.db.unlink();self.assertEqual(review_configured()['result'],'DENIED');self.assertFalse(self.db.exists())
 def test_readonly(self):
  for _ in range(3):self.assertEqual(review_configured()['result'],'PASS')
  self.assertEqual(self.db.read_bytes(),self.before);self.assertEqual(sorted(x.name for x in self.root.iterdir()),['bundle','ledger'])
if __name__=='__main__':unittest.main(verbosity=2)
