"""New mechanisms only; fixtures reuse R1 without inheriting its test cases."""
import unittest, os, json, sqlite3, hashlib, threading, urllib.request, urllib.error, copy, tempfile, shutil
from pathlib import Path
from contextlib import closing, contextmanager
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
import test_product as prior
from test_product import encode
import test_replay
from cybersec import api, pdf_reports, reports
from cybersec.fq09_product import review_configured
from cybersec.fq09_contract import validate, SCHEMA
from chain import inspect
from receipts import consume
from replay import message
from jsonschema import Draft202012Validator
from pypdf import PdfReader

class R2(unittest.TestCase):
 def setUp(self):
  self.f=prior.Product();self.f.setUp();self.addCleanup(self.f.doCleanups)
 def check(self):
  r=review_configured();validate(r);Draft202012Validator(SCHEMA).validate(r);return r
 def assert_denied(self):self.assertEqual(self.check()['result'],'DENIED')
 def test_binding_exact(self):
  r=self.check();self.assertEqual(r['result'],'PASS');b=r['receipt_binding']
  with closing(sqlite3.connect(self.f.db)) as c:
   self.assertEqual(c.execute('SELECT request,digest FROM receipts WHERE identifier=?',(b['identifier'],)).fetchone(),(b['request_sha256'],b['receipt_sha256']))
   self.assertEqual(c.execute('SELECT seq,head FROM receipt_chain WHERE identifier=?',(b['identifier'],)).fetchone(),(b['sequence'],b['link_sha256']))
  self.assertEqual(self.f.before,self.f.db.read_bytes())
 def test_valid_unrelated_signed_request(self):
  r=test_replay.Tests();r.setUp();self.f.obj['replay']=encode(r.a);self.f.save();self.assert_denied()
 def test_valid_unconsumed_identifier(self):
  a=self.f.args; r=test_replay.Tests();r.setUp();a=r.a;a['identifier']=b'z'*32;a['signature']=r.k.sign(message(a['identifier'],a['rollback_args']['checkpoint_pin'],a['registry_pin']));self.f.obj['replay']=encode(a);self.f.save();self.assert_denied()
 def test_receipt_tampering(self):
  with closing(sqlite3.connect(self.f.db)) as c:
   c.execute("UPDATE receipts SET digest=?",('0'*64,));c.commit()
  before=self.f.db.read_bytes();self.assert_denied();self.assertEqual(before,self.f.db.read_bytes())
 def test_exact_rollback(self):
  saved=self.f.db.read_bytes();r=test_replay.Tests();r.setUp();a=r.a;a['identifier']=b'j'*32;a['signature']=r.k.sign(message(a['identifier'],a['rollback_args']['checkpoint_pin'],a['registry_pin']));consume(self.f.db,a)
  with closing(sqlite3.connect(self.f.db)) as c:self.f.obj['head']=list(inspect(c))
  self.f.save();self.assertEqual(self.check()['result'],'PASS');self.f.db.write_bytes(saved);self.assert_denied()
 def test_schema_mutation(self):
  r=self.check();self.assertEqual(r['result'],'PASS');Draft202012Validator.check_schema(SCHEMA)
  for path,value in [(('verification','protected_storage'),'ESTABLISHED'),(('chain','count'),True),(('receipt_binding','sequence'),0),(('receipt_binding','extra'),1),(('production',),'GO')]:
   bad=copy.deepcopy(r);o=bad
   for k in path[:-1]:o=o[k]
   o[path[-1]]=value
   with self.subTest(path=path):
    with self.assertRaises(ValueError):validate(bad)
    self.assertFalse(Draft202012Validator(SCHEMA).is_valid(bad))
  bad=copy.deepcopy(r);del bad['verification']['anchor_trust'];self.assertFalse(Draft202012Validator(SCHEMA).is_valid(bad))
 @contextmanager
 def server(self):
  server=ThreadingHTTPServer(('127.0.0.1',0),api.make_handler(None,'test-token'));thread=threading.Thread(target=server.serve_forever);thread.start()
  try:yield f'http://127.0.0.1:{server.server_port}'
  finally:server.shutdown();thread.join();server.server_close()
 def test_http_schema(self):
  with self.server() as base:
   with urllib.request.urlopen(base+'/openapi.json',timeout=5) as r: op=json.load(r)['paths']['/api/v1/fq09/review']['get']
   self.assertEqual(op['security'],[{'BearerAuth':[]}]);url=base+'/api/v1/fq09/review';req=urllib.request.Request(url,headers={'Authorization':'Bearer test-token'})
   with urllib.request.urlopen(req,timeout=5) as r:Draft202012Validator(op['responses']['200']['content']['application/json']['schema']).validate(json.load(r))
   self.f.obj['head'][1]='0'*64;self.f.save()
   with self.assertRaises(urllib.error.HTTPError) as err:urllib.request.urlopen(req,timeout=5)
   with err.exception as r:self.assertEqual(r.code,409);Draft202012Validator(op['responses']['409']['content']['application/json']['schema']).validate(json.load(r))
 def test_pdf_real_consumer(self):
  for profile in ('technical','executive'):
   pdf,manifest=pdf_reports.write_pdf_report({},self.f.root/(profile+'.pdf'),profile=profile)
   self.assertTrue(pdf_reports.verify_pdf_manifest(pdf,manifest));text='\n'.join(p.extract_text() for p in PdfReader(pdf).pages);self.assertIn('FQ09 offline qualification',text);self.assertIn('receipt_binding.receipt_sha256:',text);self.assertIn('BLOCKED/NO-GO',text);self.assertIn('NOT_ESTABLISHED',text);self.assertEqual(self.f.before,self.f.db.read_bytes())
 def test_wal_concurrent_readonly(self):
  with closing(sqlite3.connect(self.f.db)) as writer:
   self.assertEqual(writer.execute('PRAGMA journal_mode=WAL').fetchone()[0],'wal');writer.execute('PRAGMA wal_autocheckpoint=0');writer.execute('BEGIN IMMEDIATE');writer.execute('UPDATE receipts SET digest=?',('0'*64,))
   wal=Path(str(self.f.db)+'-wal');shm=Path(str(self.f.db)+'-shm');self.assertTrue(wal.exists() and shm.exists());before=(self.f.db.read_bytes(),wal.read_bytes())
   with ThreadPoolExecutor(max_workers=8) as pool:results=list(pool.map(lambda _:review_configured(),range(16)))
   self.assertTrue(all(r['result']=='PASS' for r in results));self.assertEqual(before,(self.f.db.read_bytes(),wal.read_bytes()));self.assertTrue(writer.in_transaction);writer.rollback();self.assertEqual(self.check()['result'],'PASS')
 def test_wal_committed_tamper(self):
  with closing(sqlite3.connect(self.f.db)) as writer:
   writer.execute('PRAGMA journal_mode=WAL');writer.execute('PRAGMA wal_autocheckpoint=0');writer.execute('UPDATE receipts SET digest=?',('0'*64,));writer.commit();wal=Path(str(self.f.db)+'-wal');before=(self.f.db.read_bytes(),wal.read_bytes());self.assert_denied();self.assertEqual(before,(self.f.db.read_bytes(),wal.read_bytes()))
 def browser(self, engine):
  from playwright.sync_api import sync_playwright
  with self.server() as base, sync_playwright() as p:
   kind=getattr(p,engine);opts={'headless':True}
   if engine=='chromium':opts['executable_path']=shutil.which('chromium');opts['args']=['--no-sandbox']
   with kind.launch(**opts) as browser:
    page=browser.new_page();requests=[];errors=[];page.on('request',lambda r:requests.append((r.method,r.url)));page.on('pageerror',lambda e:errors.append(str(e)));page.goto(base+'/dashboard');page.locator('#token').fill('test-token')
    with page.expect_response(lambda r:r.url.endswith('/fq09/review')) as response:page.locator('#fq09-review').click()
    self.assertEqual(response.value.status,200);page.wait_for_function("document.querySelector('#fq09-result').textContent.includes('receipt_binding')");self.assertEqual(json.loads(page.locator('#fq09-result').inner_text())['result'],'PASS')
    self.f.obj['head'][1]='0'*64;self.f.save()
    with page.expect_response(lambda r:r.url.endswith('/fq09/review')) as response:page.locator('#fq09-review').click()
    self.assertEqual(response.value.status,409);page.wait_for_function("document.querySelector('#fq09-result').textContent.includes('DENIED')");self.assertEqual(json.loads(page.locator('#fq09-result').inner_text())['result'],'DENIED');page.locator('#token').fill('wrong')
    with page.expect_response(lambda r:r.url.endswith('/fq09/review')) as response:page.locator('#fq09-review').click()
    self.assertEqual(response.value.status,401);page.wait_for_function("document.querySelector('#fq09-result').textContent.startsWith('DENIED')");self.assertFalse(errors);self.assertTrue(all(method=='GET' and url.startswith(base) for method,url in requests));self.assertEqual(self.f.before,self.f.db.read_bytes());print(engine,browser.version,requests,flush=True)
 def test_firefox_e2e(self):self.browser('firefox')
 def test_chromium_e2e(self):self.browser('chromium')

if __name__=='__main__':unittest.main(verbosity=2)
