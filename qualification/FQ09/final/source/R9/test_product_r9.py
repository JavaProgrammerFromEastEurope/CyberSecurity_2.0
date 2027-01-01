"""R9 new consumer paths, no inherited test discovery, no scans."""
import contextlib, html, io, json, os, re, sqlite3, subprocess, sys, threading, unittest
from pathlib import Path
from http.server import ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from unittest.mock import patch
from jsonschema import Draft202012Validator
from pypdf import PdfReader
import test_product as prior
from test_product_r7 import kernel_required
from test_product_r6 import remanifest
import verify_r8 as v8
import verify_r9 as v9
from cybersec import api, cli, reports, pdf_reports, fq09_product
from cybersec.fq08_historical import credit_ledger, concurrent_credit, accounting_reporting, publication_ledger
ROOT=Path(__file__).parent
PIN8='e81de52cf1e3d5f567388cd54216151a6a366fd0619f5bbf5cfcfbd1543bfaa9'
EV8='f97259aea831af4eb95b02582395b296b1c0efd2f2ba51610e5a38b32ddbe08b'
ENDPOINTS={'/api/v1/fq09/review':'r2','/api/v1/fq09/review-legacy':'legacy','/api/v2/fq09/review':'2'}

class R9(unittest.TestCase):
    def setUp(self):
        self.f=prior.Product(); self.f.setUp(); self.addCleanup(self.f.doCleanups)
        env=patch.dict(os.environ,{'CYBERSEC_FQ09_VFS_MODE':'kernel-required'}); env.start(); self.addCleanup(env.stop)
        self.output=self.f.root/'output'; self.output.mkdir()
    def wal(self,path):
        w=sqlite3.connect(path); self.addCleanup(w.close)
        self.assertEqual(w.execute('PRAGMA journal_mode=WAL').fetchone(),('wal',))
        w.execute('PRAGMA wal_autocheckpoint=0');w.execute('CREATE TABLE r9_marker(x)');w.execute('INSERT INTO r9_marker VALUES (42)');w.commit()
        w.execute('BEGIN IMMEDIATE');w.execute('UPDATE r9_marker SET x=99')
        self.assertGreater(Path(str(path)+'-wal').stat().st_size,32)
        return w
    def product_wal(self):
        w=self.wal(self.f.db);w.execute('UPDATE receipts SET digest=?',('0'*64,));return w
    def bytes(self,path):
        return tuple(Path(str(path)+suffix).read_bytes() for suffix in ('','-wal'))
    @contextlib.contextmanager
    def server(self):
        logs=[]
        class Handler(api.make_handler(None,'test-token')):
            def log_message(self, fmt,*args): logs.append(fmt % args)
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        t=threading.Thread(target=server.serve_forever);t.start()
        try:yield f'http://127.0.0.1:{server.server_port}',logs
        finally:server.shutdown();t.join();server.server_close()
    def get(self,base,path,status=200,token='test-token'):
        req=Request(base+path,headers={'Authorization':'Bearer '+token})
        try:r=urlopen(req,timeout=20)
        except HTTPError as exc:r=exc
        with r:
            self.assertEqual(r.code,status);return json.load(r)
    def http_matrix(self,base,paths,expected,status):
        for endpoint,version in ENDPOINTS.items():
            x=self.get(base,endpoint,status);schema=paths[endpoint]['get']['responses'][str(status)]['content']['application/json']['schema']
            Draft202012Validator(schema).validate(x);self.assertTrue(x.pop('request_id'));self.assertEqual(x,expected[version]);self.assertEqual(x['production'],'BLOCKED/NO-GO')
    def expected(self,result):
        from cybersec.fq09_contract import project
        return {v:project(result,v) for v in ENDPOINTS.values()}
    def html_result(self,profile):
        doc=reports.render_html_report({},profile=profile)
        match=re.search(r'<h2>FQ09 offline qualification</h2><pre>(.*?)</pre>',doc,re.S)
        return json.loads(html.unescape(match.group(1))) if match else None
    def pdf_result(self,profile,expected):
        pdf,manifest=pdf_reports.write_pdf_report({},self.output/(profile+'.pdf'),profile=profile)
        self.assertTrue(pdf_reports.verify_pdf_manifest(pdf,manifest));text='\n'.join(p.extract_text() for p in PdfReader(pdf).pages)
        self.assertIn('FQ09 offline qualification',text)
        for key,value in expected.items():
            for k,v in ([(key+'.'+k,v) for k,v in value.items()] if isinstance(value,dict) else [(key,value)]):
                self.assertIn(f'{k}: {v}',text)
        if expected['result']=='DENIED':self.assertNotIn('receipt_binding.',text);self.assertNotIn('result: PASS',text)
    def test_strict_report_missing_configuration(self):
        for key in ('CYBERSEC_FQ09_BUNDLE','CYBERSEC_FQ09_BUNDLE_SHA256','CYBERSEC_FQ09_LEDGER'):
            with patch.dict(os.environ):
                os.environ.pop(key)
                expected=fq09_product.review_configured();self.assertEqual(expected['result'],'DENIED');self.assertEqual(self.html_result('technical'),expected)
                self.pdf_result('executive',expected)
        with patch.dict(os.environ):
            for k in ('CYBERSEC_FQ09_BUNDLE','CYBERSEC_FQ09_BUNDLE_SHA256','CYBERSEC_FQ09_LEDGER'):os.environ.pop(k)
            self.assertEqual(self.html_result('technical')['result'],'DENIED')
            os.environ['CYBERSEC_FQ09_VFS_MODE']='diagnostic';self.assertIsNone(self.html_result('technical'))
            os.environ['CYBERSEC_FQ09_VFS_MODE']='invalid';self.assertEqual(self.html_result('technical')['result'],'DENIED')
    def test_kernel_mode_rollback_consumer_parity(self):
        # Positive cross-consumer parity without WAL; no kernel enforcement credit.
        expected=fq09_product.review_configured();self.assertEqual(expected['result'],'PASS')
        with self.server() as (base,logs):
            paths=self.get(base,'/openapi.json')['paths'];self.http_matrix(base,paths,self.expected(expected),200)
            self.get(base,'/api/v2/fq09/review?mode=diagnostic',400);self.get(base,'/api/v2/fq09/review',401,token='wrong')
        for profile in ('technical','executive'):self.assertEqual(self.html_result(profile),expected);self.pdf_result(profile,expected)
        self.assertEqual(self.f.before,self.f.db.read_bytes())
    def test_strict_wal_sidecar_denial_all_consumers(self):
        self.product_wal();path=Path(str(self.f.db)+'-wal');saved=self.f.root/'wal-saved';path.rename(saved);path.symlink_to(saved)
        try:
            expected=fq09_product.review_configured();self.assertEqual(expected['result'],'DENIED')
            with self.server() as (base,logs):
                paths=self.get(base,'/openapi.json')['paths'];self.http_matrix(base,paths,self.expected(expected),409)
            for profile in ('technical','executive'):self.assertEqual(self.html_result(profile),expected);self.pdf_result(profile,expected)
            self.assertTrue(path.is_symlink())
        finally:path.unlink();saved.rename(path)
    def test_kernel_api_contracts(self):
        kernel_required();w=self.product_wal();before=self.bytes(self.f.db)
        expected=fq09_product.review_configured();self.assertEqual(expected['result'],'PASS')
        with self.server() as (base,logs):
            paths=self.get(base,'/openapi.json')['paths'];self.http_matrix(base,paths,self.expected(expected),200)
            self.get(base,'/api/v2/fq09/review?mode=diagnostic',400);self.get(base,'/api/v2/fq09/review',401,token='wrong')
            self.assertEqual(before,self.bytes(self.f.db));w.commit();after=self.bytes(self.f.db)
            denied=fq09_product.review_configured();self.assertEqual(denied['result'],'DENIED');self.http_matrix(base,paths,self.expected(denied),409)
            self.assertEqual(after,self.bytes(self.f.db))
    def test_kernel_dashboard_firefox(self):
        kernel_required();w=self.product_wal();before=self.bytes(self.f.db)
        from playwright.sync_api import sync_playwright,expect
        with self.server() as (base,logs),sync_playwright() as p:
            with p.firefox.launch(headless=True) as browser:
                page=browser.new_page();req=[];errors=[];page.on('request',lambda r:req.append((r.method,r.url)));page.on('pageerror',lambda e:errors.append(str(e)))
                nav=page.goto(base+'/dashboard');csp=nav.headers['content-security-policy'];self.assertNotIn('unsafe-eval',csp);self.assertIn("connect-src 'self'",csp)
                token=page.locator('#token');button=page.locator('#fq09-review');out=page.locator('#fq09-result');token.fill('test-token')
                for status in (200,409,401):
                    if status==409:
                        self.assertEqual(before,self.bytes(self.f.db));w.commit();after=self.bytes(self.f.db)
                    if status==401:token.fill('wrong')
                    with page.expect_response(lambda r:r.url.endswith('/api/v2/fq09/review'),timeout=20000) as response:button.click()
                    self.assertEqual(response.value.status,status)
                    if status==401:expect(out).to_have_text('DENIED — Production BLOCKED/NO-GO')
                    else:
                        expect(out).to_contain_text('"result": "'+('PASS' if status==200 else 'DENIED')+'"');body=json.loads(out.inner_text());self.assertEqual(body,response.value.json());self.assertEqual(body['schema'],'FQ09-PRODUCT/2');self.assertEqual(body['production'],'BLOCKED/NO-GO')
                        if status==200:self.assertIn('receipt_binding',body)
                        else:self.assertNotIn('receipt_binding',body)
                    expect(button).to_be_enabled()
                self.assertFalse(errors);self.assertTrue(all(m=='GET' and url.startswith(base+'/') for m,url in req));self.assertEqual(after,self.bytes(self.f.db))
    def test_kernel_pdf_html_profiles(self):
        kernel_required();w=self.product_wal();before=self.bytes(self.f.db)
        for status in ('PASS','DENIED'):
            if status=='DENIED':w.commit();before=self.bytes(self.f.db)
            expected=fq09_product.review_configured();self.assertEqual(expected['result'],status)
            for profile in ('technical','executive'):self.assertEqual(self.html_result(profile),expected);self.pdf_result(profile,expected)
            self.assertEqual(before,self.bytes(self.f.db))
    def test_kernel_historical_all_formats(self):
        kernel_required()
        for profile in ('persistent','canonical'):
            p=self.f.root/profile; mirror=self.f.root/(profile+'-mirror')
            # Exact historical ingestion API builds an independent expected view.
            # Copy rows into the source in a committed WAL transaction only.
            slot='Тест é Ω'
            if profile=='persistent':
                from cybersec.fq08_historical.evidence_credit import content_identity
                credit_ledger.Ledger(p);m=credit_ledger.Ledger(mirror);files={'synthetic':b'fixture'};pin=content_identity(files)
                m.approve(slot,pin,1);m.ingest(slot,files,{'observed':{'PASS':1,'ERROR':0,'FAIL':0,'SKIP':0,'TIMEOUT':0},'unobserved':[],'verdict':'PASS','exit':0})
                tables=('approvals','receipts')
            else:
                concurrent_credit.Ledger(p);m=concurrent_credit.Ledger(mirror);pin='a'*64
                m.approve(slot,pin,['one']);raw=json.dumps({'slot':slot,'source':pin,'log':'test_one (__main__.Tests.test_one) ... ok\n\nRan 1 test in 0.001s\n\nOK\n','exit':0}).encode()
                m.ingest(slot,raw,concurrent_credit.sha(raw));tables=('ccl_approval','ccl_receipt')
            expected=accounting_reporting.render(mirror,profile=profile)
            w=self.wal(p);w.rollback();w.execute('BEGIN IMMEDIATE')
            with contextlib.closing(sqlite3.connect(mirror)) as mc:
                for table in tables:
                    rows=mc.execute('SELECT * FROM '+table).fetchall();w.executemany('INSERT INTO '+table+' VALUES (?,?,?)',rows)
            w.commit();w.execute('BEGIN IMMEDIATE');w.execute('DELETE FROM '+tables[1]);before=self.bytes(p)
            for fmt in ('json','html','dashboard','pdf','native-pdf'):
                args=[sys.executable,'-B','-W','error::ResourceWarning','-W','error::DeprecationWarning','-m','cybersec','fq08-report-review','--ledger',str(p),'--profile',profile,'--format',fmt]
                if fmt=='native-pdf':args+=['--font',os.environ.get('FQ08_FONT','/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf')]
                run=subprocess.run(args,capture_output=True,timeout=25);self.assertEqual(run.returncode,0,run.stderr.decode())
                if fmt=='json':self.assertEqual(json.loads(run.stdout),json.loads(expected['json']))
                elif fmt=='html':self.assertEqual(run.stdout.decode().rstrip('\n'),expected['html'])
                elif fmt=='dashboard':self.assertEqual(json.loads(run.stdout),expected['dashboard'])
                else:
                    payload=''.join(''.join(page.extract_text().splitlines()) for page in PdfReader(io.BytesIO(run.stdout)).pages);self.assertEqual(json.loads(payload),json.loads(expected['json']))
            self.assertTrue(w.in_transaction);self.assertEqual(before,self.bytes(p))
            w.rollback();w.execute('BEGIN IMMEDIATE')
            if profile=='persistent':w.execute("UPDATE receipts SET digest='invalid'")
            else:w.execute("UPDATE ccl_receipt SET digest='invalid'")
            w.commit();after=self.bytes(p)
            denied=subprocess.run([sys.executable,'-B','-m','cybersec','fq08-report-review','--ledger',str(p),'--profile',profile,'--format','pdf'],capture_output=True,timeout=25)
            self.assertEqual(denied.returncode,1);self.assertEqual(denied.stdout,b'');self.assertEqual(json.loads(denied.stderr)['result'],'DENIED');self.assertEqual(after,self.bytes(p))
            w.close()
    def test_historical_publication_kernel_mode(self):
        root=self.f.root/'pub';pdf,_=publication_ledger.publish({},root,'r9')
        for status in ('BOUND_VALID','BOUND_INVALID'):
            if status=='BOUND_INVALID':pdf.write_bytes(b'changed')
            before={x.relative_to(root):x.read_bytes() for x in root.rglob('*') if x.is_file()}
            with contextlib.redirect_stdout(io.StringIO()) as out:self.assertEqual(cli.main(['fq08-publication-review','--root',str(root)]),int(status!='BOUND_VALID'))
            view=json.loads(out.getvalue());self.assertEqual(view['operations']['r9'],status);self.assertEqual(view['production'],'BLOCKED/NO-GO');self.assertEqual(before,{x.relative_to(root):x.read_bytes() for x in root.rglob('*') if x.is_file()})
    def test_r8_evidence_pin(self):
        raw=(ROOT/'history'/v8.SOURCE).read_bytes();src=v8.source(raw,PIN8)
        ev=(ROOT/'history/FQ09_Productr8_20261216T212031Z_tmp.QyTMJORMa6_Evidence.zip').read_bytes();self.assertEqual(v8.sha(ev),EV8);self.assertEqual(v8.evidence(ev,src)['pass'],27)
        old=v8.contents(raw);prefix='overlay/src/cybersec/'
        paths=[n for n in old if n.startswith(prefix+'fq08_historical/') or n in {prefix+'fq09_landlock_worker.py',prefix+'fq09_vfs.py',prefix+'fq09_paths.py',prefix+'api.py',prefix+'dashboard.py',prefix+'fq09_contract.py'}]
        self.assertGreaterEqual(len(paths),21)
        for n in paths:self.assertEqual((ROOT/n).read_bytes(),old[n],n)
    def test_r9_intake(self):
        raw=remanifest({'test_product_r9.py':Path(__file__).read_bytes()});src=v9.source(raw,v9.sha(raw));m,tests,entries=src
        f={'source_manifest.txt':m,'source_check.txt':''.join(f'./{n}: OK\n' for n in entries).encode(),'schema.txt':b'FQ09-PRODUCT/2-R9\n','overall.exit':b'0\n','environment.txt':b'Linux synthetic test fixture\nPython 3.13\n','dependencies.txt':b'Ed25519 preflight PASS\nR9 strict snapshot capability: sqlite3.deserialize=True\nLandlock ABI: 3\nR9 path ABI: size=12 access=0 fd=8\nR9 Firefox executable: PRESENT\n'}
        for i in (1,2,3):
            f[f'run_{i}.exit']=b'0\n';f[f'run_{i}.stdout']=b''
            f[f'run_{i}.stderr']=(''.join(f'{t} (__main__.R9.{t}) ... ok\n' for t in sorted(tests))+'\n'+'-'*70+f'\nRan {len(tests)} tests in 0.001s\n\nOK\n').encode()
        self.assertEqual(v9.evidence(remanifest(dict(f)),src)['classification'],'LOCAL_OR_OTHER')
        for key,value in [('dependencies.txt',f['dependencies.txt'].replace(b'PRESENT',b'MISSING')),('run_1.stderr',f['run_1.stderr'].replace(b' ... ok',b' ... ERROR',1)),('overall.exit',b'1\n')]:
            with self.subTest(key=key),self.assertRaises(ValueError):v9.evidence(remanifest({**f,key:value}),src)
if __name__=='__main__':unittest.main(verbosity=2)
