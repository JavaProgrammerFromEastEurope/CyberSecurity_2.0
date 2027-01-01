"""New R3 targeted tests; no inherited R1/R2 test discovery."""
import unittest,os,json,hashlib,sqlite3,io,re,copy
from pathlib import Path
from contextlib import closing,redirect_stdout
from urllib.request import urlopen,Request
from urllib.error import HTTPError
from jsonschema import Draft202012Validator
from pypdf import PdfReader
import test_product as prior
import test_product_r2 as r2
from cybersec import cli
from cybersec.fq09_product import review_configured
from cybersec.fq09_contract import VERSIONS, project
from cybersec.fq08_historical import accounting_consumer,accounting_reporting,native_pdf,credit_ledger,publication_ledger,publication_audit

class R3(unittest.TestCase):
 def setUp(self):
  self.f=prior.Product(); self.f.setUp(); self.addCleanup(self.f.doCleanups)
 def test_versions(self):
  r=review_configured(); self.assertEqual(r['result'],'PASS')
  for v,pair in VERSIONS.items():
   x=review_configured(v); Draft202012Validator(pair[0]).validate(x); self.assertEqual(x['production'],'BLOCKED/NO-GO'); self.assertEqual(x['verification'],r['verification']); self.assertEqual(x['chain'],r['chain'])
   self.assertEqual('receipt_binding' in x,v!='legacy')
   with redirect_stdout(io.StringIO()) as out:self.assertEqual(cli.main(['fq09-review','--contract',v]),0)
   self.assertEqual(json.loads(out.getvalue()),x)
  self.assertFalse(Draft202012Validator(VERSIONS['legacy'][0]).is_valid(r));self.assertFalse(Draft202012Validator(VERSIONS['2'][0]).is_valid(r))
  self.f.obj['head'][1]='0'*64;self.f.save()
  for v,pair in VERSIONS.items():
   x=review_configured(v);Draft202012Validator(pair[1]).validate(x);self.assertEqual(x['result'],'DENIED')
  self.assertEqual(self.f.before,self.f.db.read_bytes())
 def test_http_versions(self):
  with r2.R2.server(self) as base:
   with urlopen(base+'/openapi.json',timeout=5) as res:paths=json.load(res)['paths']
   for endpoint,v in [('/api/v1/fq09/review','r2'),('/api/v1/fq09/review-legacy','legacy'),('/api/v2/fq09/review','2')]:
    op=paths[endpoint]['get'];self.assertEqual(op['security'],[{'BearerAuth':[]}]); req=Request(base+endpoint,headers={'Authorization':'Bearer test-token'})
    with urlopen(req,timeout=5) as res: body=json.load(res);Draft202012Validator(op['responses']['200']['content']['application/json']['schema']).validate(body);self.assertEqual(body['result'],'PASS');self.assertEqual('receipt_binding' in body,v!='legacy')
   self.f.obj['head'][1]='0'*64;self.f.save()
   for endpoint in ('/api/v1/fq09/review','/api/v1/fq09/review-legacy','/api/v2/fq09/review'):
    with self.assertRaises(HTTPError) as err:urlopen(Request(base+endpoint,headers={'Authorization':'Bearer test-token'}),timeout=5)
    with err.exception as res:self.assertEqual(res.code,409);Draft202012Validator(paths[endpoint]['get']['responses']['409']['content']['application/json']['schema']).validate(json.load(res))
 def test_historical_accounting(self):
  pins=json.loads(Path(__file__).with_name('historical_r3_pins.json').read_text());modroot=Path(accounting_consumer.__file__).parent
  for name,pin in pins.items(): self.assertEqual(hashlib.sha256((modroot/name).read_bytes()).hexdigest(),pin)
  path=self.f.root/'accounting';credit_ledger.Ledger(path).approve('Тест é Ω','a'*64,1);before=path.read_bytes()
  snap=accounting_consumer.snapshot(path,profile='persistent');self.assertEqual(set(snap),{'schema','scope','production','accounting'});self.assertEqual(snap['schema'],'FQ08-CONSUMER/1');self.assertEqual(snap['production'],'BLOCKED/NO-GO');self.assertEqual(snap['accounting']['verified_local_pass'],0)
  self.assertEqual(json.loads(accounting_consumer.json_report(path,profile='persistent')),json.loads(json.dumps(snap)));self.assertEqual(accounting_consumer.dashboard(path,profile='persistent')['verified_local_pass'],0)
  view=accounting_reporting.render(path,profile='persistent');self.assertEqual(json.loads(view['json'])['schema'],'FQ08-REPORTING/1');self.assertEqual(before,path.read_bytes());self.assertEqual(self.f.before,self.f.db.read_bytes())
  with self.assertRaises((ValueError,sqlite3.Error)):accounting_consumer.snapshot(self.f.db,profile='persistent')
 def test_historical_native_pdf(self):
  path=self.f.root/'accounting';credit_ledger.Ledger(path).approve('Тест é Ω','a'*64,1);before=path.read_bytes();font=os.environ.get('FQ08_FONT','/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf')
  pdf,payload=native_pdf.render_native(path,profile='persistent',font_path=font);self.assertIn('Тест é Ω',payload);self.assertEqual(''.join(''.join(p.extract_text().splitlines()) for p in PdfReader(io.BytesIO(pdf)).pages),payload);self.assertEqual(before,path.read_bytes())
 def test_historical_publication(self):
  root=self.f.root/'publication';p,m=publication_ledger.publish({},root,'r3');before={str(x.relative_to(root)):x.read_bytes() for x in root.rglob('*') if x.is_file()};view=publication_audit.inspect(root);self.assertEqual(view['operations']['r3'],'BOUND_VALID');self.assertEqual(view['production'],'BLOCKED/NO-GO');self.assertEqual(before,{str(x.relative_to(root)):x.read_bytes() for x in root.rglob('*') if x.is_file()});self.assertEqual(self.f.before,self.f.db.read_bytes())
 def test_path_substitution(self):
  link=self.f.root/'alias';link.symlink_to(self.f.db);os.environ['CYBERSEC_FQ09_LEDGER']=str(link);self.assertEqual(review_configured()['result'],'DENIED');os.environ['CYBERSEC_FQ09_LEDGER']=str(self.f.db)
  alias=self.f.root/'bundle-alias';alias.symlink_to(self.f.bundle);os.environ['CYBERSEC_FQ09_BUNDLE']=str(alias);self.assertEqual(review_configured()['result'],'DENIED');os.environ['CYBERSEC_FQ09_BUNDLE']=str(self.f.bundle)
  parent=self.f.root/'parent-alias';parent.symlink_to(self.f.root,target_is_directory=True);os.environ['CYBERSEC_FQ09_LEDGER']=str(parent/'ledger');self.assertEqual(review_configured()['result'],'DENIED');os.environ['CYBERSEC_FQ09_LEDGER']=str(self.f.db);self.assertEqual(review_configured()['result'],'PASS');self.assertEqual(self.f.before,self.f.db.read_bytes())
 def test_wal_sidecar_substitution(self):
  # WAL sidecar symlink is rejected even if it points to identical bytes.
  with closing(sqlite3.connect(self.f.db)) as c:
   c.execute('PRAGMA journal_mode=WAL');c.execute('PRAGMA wal_autocheckpoint=0');c.execute('BEGIN IMMEDIATE');c.execute('UPDATE receipts SET digest=digest');c.rollback()
   wal=Path(str(self.f.db)+'-wal');self.assertTrue(wal.exists());self.assertEqual(review_configured()['result'],'PASS');other=self.f.root/'wal-copy';wal.rename(other);wal.symlink_to(other)
   try:self.assertEqual(review_configured()['result'],'DENIED')
   finally:wal.unlink();other.rename(wal)
 def test_firefox_e2e(self):
  from playwright.sync_api import sync_playwright,expect
  with r2.R2.server(self) as base,sync_playwright() as p:
   with p.firefox.launch(headless=True) as browser:
    page=browser.new_page();requests=[];errors=[];page.on('request',lambda r:requests.append((r.method,r.url)));page.on('pageerror',lambda e:errors.append(str(e)));nav=page.goto(base+'/dashboard');csp=nav.headers['content-security-policy'];self.assertNotIn('unsafe-eval',csp);self.assertIn("connect-src 'self'",csp)
    token=page.locator('#token');button=page.locator('#fq09-review');result=page.locator('#fq09-result');token.fill('test-token')
    for status in (200,409,401):
     if status==409:self.f.obj['head'][1]='0'*64;self.f.save()
     if status==401:token.fill('wrong')
     with page.expect_response(lambda r:r.url.endswith('/api/v2/fq09/review')) as response:button.click()
     self.assertEqual(response.value.status,status)
     if status==401:expect(result).to_have_text('DENIED — Production BLOCKED/NO-GO',timeout=10000)
     else:
      expect(result).to_contain_text('"result": "'+('PASS' if status==200 else 'DENIED')+'"',timeout=10000);body=json.loads(result.inner_text());self.assertEqual(body,response.value.json());self.assertEqual(body['production'],'BLOCKED/NO-GO');self.assertEqual(body['schema'],'FQ09-PRODUCT/2')
     expect(button).to_be_enabled(timeout=10000)
    self.assertFalse(errors);self.assertTrue(all(method=='GET' and url.startswith(base) for method,url in requests));self.assertEqual(self.f.before,self.f.db.read_bytes());print('Firefox',browser.version,'CSP',csp,'requests',requests,flush=True)
if __name__=='__main__':unittest.main(verbosity=2)
