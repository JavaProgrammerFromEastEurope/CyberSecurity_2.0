"""WP01 R9 offline intake, canonical unsigned release binding, and signature verification.
No scanner, subprocess or source code execution; historical bytes are inputs.
A cryptographic signature is not evidence of independent key custody.
"""
import argparse, ast, base64, csv, hashlib, io, json, pathlib, posixpath, re, stat, sys, zipfile
import trace_review_r9 as tr
PARENT='635e5f9b0af1d7ded0b9c2b6ca80929f455c5daa2e32ca35677d16727f76fec8'
RAW='0f97be033c54fe6fac28b4b293542a93443f9da4eef24fed47fed7776adf7e10'
NATIVE='194bcb676064872ff5b07d802bb9f90f01581ba06213f07b731c969165f7ce24'
LOCAL_WHEEL='4479a4ea6a02181489cb33af075d5c4d632892797cc2ead5b51aeffbb9c97829'
NATIVE_WHEEL='c72cc55b23eb1832f693af40eb642924f12698a8012c7998a15eaefb1515f7f2'
WHEEL='cybersec_orchestrator-2.45.0-py3-none-any.whl'
GIT_HEAD='349d783506287ce1d32da9f2cd4604b62483b845'
GIT_TREE='630244aa5c6b879a9cfc83961a57677d4cbd8aae'
STRICT=['-B','-W','error::ResourceWarning','-W','error::DeprecationWarning']
DOMAIN=b'CYBERSEC-WP01-RELEASE-BINDING/4\x00'
GATE={'wp01':'BLOCKED_PARTIAL','wp02':'NOT_OPENED','production':'BLOCKED/NO-GO'}
KERNEL={'filter':'seccomp','socket_denial_errno':1,'exec_denial_errno':1,'rules':['socket','socketpair','connect','bind','listen','accept','accept4','sendto','sendmsg','sendmmsg','execve','execveat','io_uring_setup','io_uring_enter','io_uring_register']}
BUILD_CODE='import sys,warnings; from setuptools.warnings import SetuptoolsDeprecationWarning; warnings.simplefilter("error",SetuptoolsDeprecationWarning); from setuptools.build_meta import build_wheel; print(build_wheel(sys.argv[1]))'
def need(condition,message):
    if not condition:raise ValueError(message)
def sha(x):return hashlib.sha256(x).hexdigest()
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def equal(a,b):return canonical(a)==canonical(b)
def pairs(rows):
    out={}
    for k,v in rows:
        need(k not in out,'duplicate JSON field: '+k);out[k]=v
    return out
def obj(x):return json.loads(x,object_pairs_hook=pairs,parse_constant=lambda k:(_ for _ in ()).throw(ValueError('nonfinite JSON')))
def absolute(s):return isinstance(s,str) and s.startswith('/') and posixpath.normpath(s)==s and '\x00' not in s and '\\' not in s
def unpack(raw,pin=None,manifest=True):
    need(pin is None or sha(raw)==pin,'external SHA-256 mismatch')
    need(0<len(raw)<10_000_000,'archive size limit')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist();need(len(infos)<=5000 and sum(i.file_size for i in infos)<150_000_000,'archive expansion bounds')
        out={}
        for i in infos:
            n=i.filename;p=pathlib.PurePosixPath(n)
            need(n not in out and not i.is_dir() and not p.is_absolute() and '..' not in p.parts and '\\' not in n and p.as_posix()==n and not stat.S_ISLNK(i.external_attr>>16),'unsafe or duplicate ZIP member')
            out[n]=z.read(i) # ZipFile verifies each member CRC
    if manifest:
        declared={}
        for line in out['SHA256SUMS.txt'].decode().splitlines():
            h,n=line.split('  ',1);n=n.removeprefix('./')
            need(n not in declared and re.fullmatch('[0-9a-f]{64}',h) is not None,'duplicate/invalid manifest row');declared[n]=h
        need(declared=={n:sha(b) for n,b in out.items() if n!='SHA256SUMS.txt'},'manifest mismatch')
    return out
def wheel(raw,pin=None):
    f=unpack(raw,pin,False);need(len(f)==96,'wheel member inventory')
    rec=[n for n in f if n.endswith('.dist-info/RECORD')];need(len(rec)==1,'RECORD inventory')
    rows=list(csv.reader(io.StringIO(f[rec[0]].decode())))
    need(len(rows)==96 and all(len(row)==3 for row in rows) and {x[0] for x in rows}==set(f),'RECORD roster')
    checked=[]
    for n,h,s in rows:
        if n==rec[0]:need(h==s=='','self RECORD');continue
        need(h=='sha256='+base64.urlsafe_b64encode(hashlib.sha256(f[n]).digest()).decode().rstrip('=') and s==str(len(f[n])),'RECORD entry '+n)
        checked.append({'name':n,'sha256':sha(f[n]),'bytes':len(f[n])})
    need(sum(n.startswith('cybersec/') and n.endswith('.py') for n in f)==90,'module count')
    return f,checked
def names(source):
    tree=ast.parse(source.decode());classes=[n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Contracts'];need(len(classes)==1,'test class')
    names={n.name for n in classes[0].body if isinstance(n,ast.FunctionDef) and n.name.startswith('test_')};need(len(names)==18,'test source roster')
    return names
def roster(log,expected):
    txt=log.decode()
    matches=re.findall(r'^(test_\w+) \(__main__\.Contracts\.\1\) \.\.\. ok$',txt,re.M)
    need(len(matches)==len(set(matches))==18 and set(matches)==expected and re.search(r'^Ran 18 tests in [\d.]+s$',txt,re.M) and txt.rstrip().endswith('OK'),'unittest log roster or summary')
def result(x):
    vals={'tests':18,'failures':0,'errors':0,'skipped':0,'success':True,'kernel':KERNEL,'blocked_events':[],'installed_payload_unchanged':True,'outside_sentinel_unchanged':True,'scans':0}
    for k,v in vals.items():need(equal(x.get(k),v),'native result '+k)
    need(len(x['audit_events'])==175 and all(isinstance(y,list) and len(y)==2 and isinstance(y[1],str) and y[1]!='EXTERNAL' and not y[1].startswith('/') and '..' not in pathlib.PurePosixPath(y[1]).parts for y in x['audit_events']),'audit events')
    need(len(x['unchanged_receipts'])==21 and all(type(r['unchanged_entries']) is int and r['unchanged_entries']>=0 and r['test'].startswith('test_') for r in x['unchanged_receipts']),'snapshot receipts')
def run_commands(get,base,i):
    work=base+f'/work{i}';py=work+'/venv/bin/python';out=base+f'/evidence/run{i}/trace.log'
    cmd=obj(get('test.command.json'));need(isinstance(cmd,list) and len(cmd)==17 and absolute(cmd[0]) and posixpath.basename(cmd[0])=='strace','strace command')
    script=cmd[-1];need(absolute(script) and posixpath.basename(script)=='test_offline_r8.py','script path')
    src=posixpath.dirname(script)
    need(cmd[1:10]==['-f','-qq','-yy','-s','256','-e','trace=%file,%desc,%memory,%process,%network','-o',out] and cmd[10:]==[py,*STRICT,script],'trace argv')
    v=obj(get('venv.command.json'));need(isinstance(v,list) and absolute(v[0]) and v[1:]==[*STRICT,'-m','venv',work+'/venv'],'venv argv')
    d=obj(get('dependencies.command.json'));prefix=[py,*STRICT,'-m','pip','install','--no-index','--no-deps','--no-compile','--require-hashes','--find-links'];need(isinstance(d,list) and d[:len(prefix)]==prefix and len(d)==len(prefix)+3 and absolute(d[len(prefix)]) and d[-2:]==['-r',src+'/NATIVE_BUILD.lock'],'dependencies argv')
    expected={'build':[py,*STRICT,'-c',BUILD_CODE,work+'/wheel'],'install':[py,*STRICT,'-m','pip','install','--no-index','--no-deps','--no-compile',work+'/wheel/'+WHEEL],'pip_check':[py,*STRICT,'-m','pip','check'],'identity':[py,*STRICT,src+'/verify_installed_r8.py','--wheel',work+'/wheel/'+WHEEL]}
    for k,v in expected.items():need(obj(get(k+'.command.json'))==v,'command '+k)
    for k in ('venv','dependencies','build','install','pip_check','identity','test'):
        need(get(k+'.exit').strip()==b'0','nonzero exit '+k);get(k+'.stdout');get(k+'.stderr')
    need(get('pip_check.stdout').strip()==b'No broken requirements found.','pip check')
    return cmd[10:],work+'/sandbox'
def intake(parent_bytes,raw_bytes,native_bytes,review_traces=True):
    p=unpack(parent_bytes,PARENT);raw=unpack(raw_bytes,RAW);n=unpack(native_bytes,NATIVE)
    receipt=obj(p['R8_SOURCE_RECEIPT.json']);need(n['source_receipt.json']==p['R8_SOURCE_RECEIPT.json'],'source receipt differs');need(n['wheel_receipts_verified.json']==p['NATIVE_VENDOR_RECEIPTS.json'],'vendor receipt differs')
    local,local_checked=wheel(p['installed/'+WHEEL],LOCAL_WHEEL)
    need(receipt['wheel_sha256']==LOCAL_WHEEL and receipt['wheel_payload']=={k:sha(v) for k,v in local.items()},'local payload receipt')
    need(receipt['modules']=={k:sha(v) for k,v in local.items() if k.startswith('cybersec/') and k.endswith('.py')},'source module receipt')
    s=obj(n['NATIVE_STATUS.json'])
    for k,v in {'schema':'WP01-R8-NATIVE/1','source_sha256':PARENT,'system':'Linux','machine':'aarch64','WP01':'BLOCKED_PARTIAL','WP02':'NOT_OPENED','production':'BLOCKED/NO-GO','native_r5_reruns':0,'scan_executions':0,'independent_host_attestation':False,'independent_release_binding':False,'exit':2,'reproducible':True,'native_test_gate':'PASS_TRACE_REVIEW_PENDING'}.items():need(equal(s.get(k),v),'native status '+k)
    need('ID=ubuntu' in n['os-release.txt'].decode().splitlines() and isinstance(s['python'],str) and s['python'].startswith('3.14.'),'reported native OS/Python')
    base=s['raw_work'];need(absolute(base) and re.fullmatch(r'/tmp/wp01r8-native-[A-Za-z0-9_-]+',base),'native root')
    expected=[{'run':i,'status':'TESTS_PASS_TRACE_REVIEW_PENDING','wheel_sha256':NATIVE_WHEEL,'local_payload_equal':True} for i in range(1,4)]
    need(equal(s['runs'],expected),'native run receipts')
    results=[];test_names=names(p['test_offline_r8.py'])
    for i in range(1,4):
        get=lambda k:n[f'run{i}/'+k]
        argv,root=run_commands(get,base,i)
        w,checked=wheel(get(WHEEL),NATIVE_WHEEL);need(w==local and checked==local_checked,'native wheel payload')
        identity=obj(get('identity.stdout'))
        need(equal(identity,{'wheel_sha256':NATIVE_WHEEL,'wheel_record_entries':96,'installed_original_members_checked':95,'installed_python_modules':90,'installed_record_original_hashes_match':True,'files':checked}),'installed wheel identity receipt')
        r=obj(get('result.json'));result(r);roster(get('test.stderr'),test_names)
        need(get('test.stdout')==b'','unexpected stdout')
        trace=tr.review(get('trace.log').decode(),root,get('test.stderr'),argv) if review_traces else None
        row={'run':i,'tests':18,'test_roster':sorted(test_names),'native_wheel_sha256':sha(get(WHEEL)),'native_result_sha256':sha(get('result.json')),'installed_identity_sha256':sha(get('identity.stdout')),'trace_sha256':sha(get('trace.log')),'trace':trace,'native_test_status':'SCOPED_PASS','trace_status':trace['status'] if trace else 'NOT_REVIEWED'}
        results.append(row)
    trace_count=sum(r['trace_status']=='SCOPED_TRACE_REVIEW_PASS' for r in results)
    return {**GATE,'schema':'WP01-R9-INTAKE/1','r8_archive_sha256':PARENT,'historical_raw_sha256':RAW,'r8_native_archive_sha256':NATIVE,'r8_native_manifest_entries':len(n)-1,'r8_source_receipt_sha256':sha(p['R8_SOURCE_RECEIPT.json']),'local_wheel_sha256':LOCAL_WHEEL,'native_wheel_sha256':NATIVE_WHEEL,'wheel_payload_manifest_sha256':sha(canonical(receipt['wheel_payload'])),'wheel_member_count':96,'git_candidate_commit':GIT_HEAD,'git_candidate_tree':GIT_TREE,'native_pass':54,'new_scoped_trace_pass':trace_count,'historical_scoped_traces':12,'cumulative_scoped_traces':12+trace_count,'original_native_gate_exit':2,'selected_pass_before':816,'selected_native_before':270,'selected_pass_after_intake':870,'selected_native_after_intake':324,'formal_credit':0,'native_reruns':0,'scans':0,'independent_host_attestation':False,'independent_release_binding':False,'full_os_write_audit':False,'runs':results}
def request(intake_result):
    need(intake_result['new_scoped_trace_pass']==3 and intake_result['native_pass']==54 and intake_result['original_native_gate_exit']==2,'scoped intake incomplete')
    return {**GATE,'schema':'WP01-R9-RELEASE-BINDING/1','purpose':'R8_OFFLINE_CANDIDATE_REVIEW_ONLY','independent_custody':'EXTERNAL_REVIEW_REQUIRED','formal_credit':0,'intake_sha256':sha(canonical(intake_result)),'r8_archive_sha256':PARENT,'historical_raw_sha256':RAW,'r8_native_archive_sha256':NATIVE,'r8_source_receipt_sha256':intake_result['r8_source_receipt_sha256'],'local_wheel_sha256':LOCAL_WHEEL,'native_wheel_sha256':NATIVE_WHEEL,'wheel_payload_manifest_sha256':intake_result['wheel_payload_manifest_sha256'],'wheel_member_count':96,'git_candidate_commit':GIT_HEAD,'git_candidate_tree':GIT_TREE,'native_runs':[{k:r[k] for k in ('run','native_wheel_sha256','native_result_sha256','installed_identity_sha256','trace_sha256')} for r in intake_result['runs']],'native_pass_scoped':54,'native_trace_scoped':3,'original_native_gate_exit':2,'full_os_write_audit':False}
def verify_signature(expected,request_bytes,pub,sig,pin):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    need(request_bytes==canonical(expected)+b'\n','request not reconstructed canonical bytes')
    need(isinstance(pin,str) and re.fullmatch('[0-9a-f]{64}',pin) and len(pub)==32 and sha(pub)==pin and len(sig)==64,'public key pin or signature length')
    try:Ed25519PublicKey.from_public_bytes(pub).verify(sig,DOMAIN+canonical(expected))
    except InvalidSignature as e:raise ValueError('invalid signature') from e
    return {**GATE,'cryptographic_signature':'PASS','signer_key_sha256':pin,'request_sha256':sha(request_bytes),'independent_custody':'EXTERNAL_REVIEW_REQUIRED','independent_release_binding':False,'formal_credit':0}
def main():
    p=argparse.ArgumentParser();p.add_argument('--parent',required=True,type=pathlib.Path);p.add_argument('--raw',required=True,type=pathlib.Path);p.add_argument('--native',required=True,type=pathlib.Path);p.add_argument('--out',type=pathlib.Path);p.add_argument('--request',type=pathlib.Path);p.add_argument('--public-key',type=pathlib.Path);p.add_argument('--signature',type=pathlib.Path);p.add_argument('--trusted-key-sha256');p.add_argument('--final-gate',action='store_true');a=p.parse_args()
    try:
        x=intake(a.parent.read_bytes(),a.raw.read_bytes(),a.native.read_bytes())
        need(x['new_scoped_trace_pass']==3,'trace review incomplete')
        req=request(x)
        supplied=[a.request,a.public_key,a.signature,a.trusted_key_sha256]
        if any(supplied):
            need(all(supplied),'all detached signature inputs required')
            print(json.dumps(verify_signature(req,a.request.read_bytes(),a.public_key.read_bytes(),a.signature.read_bytes(),a.trusted_key_sha256),indent=2))
        if a.out:
            a.out.mkdir(parents=True,exist_ok=False)
            (a.out/'INTAKE_RESULTS.json').write_bytes(canonical(x)+b'\n')
            (a.out/'RELEASE_BINDING_REQUEST.json').write_bytes(canonical(req)+b'\n')
            (a.out/'RELEASE_BINDING_SIGNING_PAYLOAD.bin').write_bytes(DOMAIN+canonical(req))
        print(json.dumps({k:v for k,v in x.items() if k!='runs'},indent=2))
        return 2 if a.final_gate else 0
    except (ValueError,TypeError,KeyError,IndexError,OSError,zipfile.BadZipFile) as e:
        print('DENIED:',e,file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
