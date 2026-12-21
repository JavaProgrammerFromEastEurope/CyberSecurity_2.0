import copy, io,json,stat,unittest,zipfile
import receipt as r
NAME='DAY04_NATIVE_PARSER_'+'a'*32+'.zip'

def sample():
    s=dict(ssh_exit_code=0,native_parser='PASS',lab_admission='BLOCKED',production='BLOCKED/NO-GO',source_identity='REMOTE_SELF_REPORT',remote_quiescence='UNVERIFIED',active_scan='NOT_RUN',nuclei_scan='NOT_RUN')
    d=dict(classification='NATIVE_PARSER_ONLY',production='BLOCKED/NO-GO',stage71='NOT_OPENED',active_scan='NOT_RUN',nuclei_scan='NOT_RUN',day03_matrix='1/12',lab_admission='BLOCKED',egress_enforcement='NOT_VERIFIED',pid_policy=384,pid_os_enforcement='NOT_VERIFIED',parser='PASS',binary_sha256=r.BIN,template_sha256=r.TEMPLATE,architecture='aarch64',version=dict(exit_code=0,stdout='v3.11.1',stderr=''),validation=dict(exit_code=0,stdout='All templates validated successfully',stderr=''))
    return s,d

def archive(s,d,extra=None,manifest=True):
    files={'stdout.json':json.dumps(d).encode(),'stderr.txt':b'','status.json':json.dumps(s).encode()}
    files['SHA256SUMS.txt']=''.join(r.sha(files[n])+'  '+n+'\n' for n in sorted(files)).encode() if manifest else b'bad'
    if extra:files.update(extra)
    f=io.BytesIO()
    with zipfile.ZipFile(f,'w',zipfile.ZIP_DEFLATED) as z:
        for k,v in files.items():z.writestr(k,v)
    b=f.getvalue();return b,(r.sha(b)+'  '+NAME+'\n').encode(),NAME

def marker(**kw):
    d={'template-id':'day04-reference-marker','info':{'severity':'info'},'type':'http','matched-at':r.FIXTURE,'matcher-status':True};d.update(kw);return json.dumps(d).encode()

class Tests(unittest.TestCase):
    def test_pass(self):
        x=r.audit_parser(*archive(*sample()));self.assertEqual(x['parser'],'REPORTED_PASS');self.assertEqual(x['lab_admission'],'BLOCKED')
    def test_sidecar(self):
        a,_,n=archive(*sample());self.assertRaises(r.Rejected,r.audit_parser,a,b'bad',n)
    def test_manifest(self):self.assertRaises(r.Rejected,r.audit_parser,*archive(*sample(),manifest=False))
    def test_extra(self):self.assertRaises(r.Rejected,r.audit_parser,*archive(*sample(),extra={'../evil':b'bad'}))
    def test_big(self):self.assertRaises(r.Rejected,r.audit_parser,*archive(*sample(),extra={'stderr.txt':b'x'*(r.MAX+1)}))
    def test_name(self):
        a,h,_=archive(*sample());self.assertRaises(r.Rejected,r.audit_parser,a,h,'bad.zip')
    def test_duplicate_json(self):self.assertRaises(r.Rejected,r.obj,b'{"x":1,"x":2}')
    def test_nan(self):self.assertRaises(r.Rejected,r.obj,b'{"x":NaN}')
    def test_marker(self):
        d=r.marker_preview(marker(request='Cookie: SECRET'));self.assertEqual(d['findings'],[]);self.assertNotIn('SECRET',json.dumps(d));self.assertEqual(d['observation']['method'],'GET')
    def test_marker_duplicate(self):self.assertRaises(r.Rejected,r.marker_preview,marker()+b'\n'+marker())
    def test_marker_empty(self):self.assertRaises(r.Rejected,r.marker_preview,b'')
    def test_marker_scope(self):
        for url in ('http://127.0.0.1:18080/other','http://127.0.0.1:18080/?x=1','https://example.com','http://user@127.0.0.1:18080/'):
            with self.subTest(url=url):self.assertRaises(r.Rejected,r.marker_preview,marker(**{'matched-at':url}))
    def test_marker_severity(self):self.assertRaises(r.Rejected,r.marker_preview,marker(info={'severity':'critical'}))
    def test_marker_unmatched(self):self.assertRaises(r.Rejected,r.marker_preview,marker(**{'matcher-status':False}))
    def test_marker_template(self):self.assertRaises(r.Rejected,r.marker_preview,marker(**{'template-id':'unknown'}))

def add_tests():
    cases=[('ssh_exit_code',False,'s'),('native_parser','BLOCKED','s'),('source_identity','ATTESTED','s'),('remote_quiescence','PASS','s'),('production','GO','s'),('lab_admission','GO','d'),('active_scan','PASS','d'),('nuclei_scan','PASS','s'),('binary_sha256','0'*64,'d'),('template_sha256','0'*64,'d'),('architecture','x86_64','d'),('stage71','OPEN','d'),('pid_policy',256,'d'),('day03_matrix','12/12','d'),('pid_os_enforcement','PASS','d'),('egress_enforcement','PASS','d'),('version',dict(exit_code=0,stdout='v3.11.10',stderr=''),'d'),('validation',dict(exit_code=0,stdout='ok',stderr=''),'d'),('validation',dict(exit_code=1,stdout='All templates validated successfully',stderr=''),'d'),('validation',dict(exit_code=0,stdout='All templates validated successfully',stderr='encountered errors while performing template validation'),'d')]
    for i,(k,v,loc) in enumerate(cases):
        def test(self,k=k,v=v,loc=loc):
            s,d=sample();(s if loc=='s' else d)[k]=v;self.assertRaises(r.Rejected,r.audit_parser,*archive(s,d))
        setattr(Tests,'test_reject_%02d'%i,test)
add_tests()
if __name__=='__main__':unittest.main()
