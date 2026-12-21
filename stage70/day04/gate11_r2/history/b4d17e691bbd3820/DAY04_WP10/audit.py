"""Exact inherited evidence verification and read-only original UTM delegation."""
import argparse, hashlib, io, json, os, pathlib, re, subprocess, sys, tempfile, time, uuid, zipfile
ROOT=pathlib.Path(__file__).resolve().parent
PREFIX='Stage70_DAY04_WP10_WP12_'
SUFFIXES=('SOURCE_LT10MB','QA_AND_EVIDENCE','SHA256_CHECKSUM')
BASE=PREFIX+'ISOLATED_FIXTURE_CANDIDATE'
PINS=dict(zip(SUFFIXES,('ab3a1677b153d01898966f78beb766f8388fa24cfd69cb55ec14ddbbbf903deb','46e40186e4fcad7338d51db6cd87a25744037ae9b3ff3328b223123e111f1588','a8652700e9ed11549ea18217a0ebccad13cf21536d3548728505d686beb7bae2')))
EVIDENCE='EVIDENCE(20261128-185407).zip'; EVIDENCE_PIN='81d6b136666acb7edd297a48449d2529a2af3bcbe1fad5370ecbd6b7ee587963'
MARKER='DAY04_ISOLATED_MARKER_bb245b4037f64702bbd23273ab276523.zip'; MARKER_PIN='5c472adaa15c8ca44a925e03409b22b1e1b08a15dbeac79b4760b42541d960be'
REF_PIN='87a98733d9c33ee96a8aa75f9b4be9658ca2cc8f0afdfea34f64e9aacfb9e372'
CMD=[sys.executable,'-B','-W','error::ResourceWarning','-W','error::DeprecationWarning']
def require(ok,reason):
    if not ok:raise ValueError(reason)
def sha(b):return hashlib.sha256(b).hexdigest()
def read(p):return pathlib.Path(p).read_bytes()
def checked(raw):
    z=zipfile.ZipFile(io.BytesIO(raw));require(z.testzip() is None,'ZIP_CRC');require(len(z.namelist())==len(set(z.namelist())),'DUPLICATE_MEMBER');return z

def unpack(raw,dest):
    with checked(raw) as z:
        for i in z.infolist():
            p=pathlib.PurePosixPath(i.filename);require(not p.is_absolute() and '..' not in p.parts and '\\' not in i.filename,'ZIP_PATH');require((i.external_attr>>16)&0o170000!=0o120000,'ZIP_SYMLINK')
            target=dest.joinpath(*p.parts)
            if i.is_dir():target.mkdir(parents=True,exist_ok=True);continue
            target.parent.mkdir(parents=True,exist_ok=True);b=z.read(i);require(not target.exists() or read(target)==b,'ZIP_COLLISION');target.write_bytes(b)

def restore(bundle,dest):
    for suffix,pin in PINS.items():
        raw=read(bundle/(BASE+'_'+suffix+'.zip'));require(sha(raw)==pin,'BASE_PIN_'+suffix);unpack(raw,dest)
    # Each predecessor is verified using the checksum archive inside the pinned parent.
    for name in ('PARSER_RECEIPT_CANDIDATE','NATIVE_PARSER_CANDIDATE','RUNTIME_REFERENCE_CANDIDATE','OFFLINE_CANDIDATE'):
        base=PREFIX+name;unpack(read(dest/(base+'_SHA256_CHECKSUM.zip')),dest)
        for suffix in SUFFIXES[:2]:
            filename=base+'_'+suffix+'.zip';raw=read(dest/filename);parts=read(dest/(filename+'.sha256')).decode().split();require(parts==[sha(raw),filename],'INHERITED_PIN');unpack(raw,dest)
    base='Stage70_V75_R32_R31_BASE_B384_RECEIPTS_CANDIDATE';unpack(read(dest/(base+'_SHA256_CHECKSUM.zip')),dest)
    for suffix in SUFFIXES[:2]:
        filename=base+'_'+suffix+'.zip';raw=read(dest/filename);require(read(dest/(filename+'.sha256')).decode().split()==[sha(raw),filename],'R32_PIN');unpack(raw,dest)
    require(sha(read(dest/'DAY04_RUNTIME/runtime.py'))==sha(read(ROOT/'reference_runtime.py'))==REF_PIN,'REFERENCE_PIN')

def verify_marker(bundle,dest):
    raw=read(bundle/EVIDENCE);require(sha(raw)==EVIDENCE_PIN,'EVIDENCE_PIN')
    with checked(raw) as z:
        name='EVIDENCE/'+MARKER;b=z.read(name);require(sha(b)==MARKER_PIN and z.read(name+'.sha256').decode().split()==[MARKER_PIN,MARKER],'MARKER_PIN')
        with checked(b) as q:
            require(set(q.namelist())=={'SHA256SUMS.txt','status.json','stderr.txt','stdout.json'},'MARKER_MEMBERS')
            expected=''.join(f'{sha(q.read(n))}  {n}\n' for n in ('status.json','stderr.txt','stdout.json'));require(q.read('SHA256SUMS.txt').decode()==expected,'MARKER_MANIFEST')
        marker=dest/MARKER;marker.write_bytes(b)
    script='''import json,sys,zipfile,pathlib
import launcher
_,parser=launcher.audit(pathlib.Path.cwd().parent)
with zipfile.ZipFile(sys.argv[1]) as z:
 s=json.loads(z.read('status.json'));r=launcher.classify(s['ssh_exit_code'],z.read('stdout.json'))
 if not all(s[k]==v for k,v in r.items()) or s['marker_runtime']!='OPERATOR_REPORTED_FIXTURE_PASS':raise ValueError('MARKER_STATUS_MISMATCH')
 print(json.dumps({'parser':parser,'marker':r},sort_keys=True))
'''
    cp=subprocess.run(CMD+['-c',script,str(marker)],cwd=dest/'DAY04_ISOLATED',capture_output=True,timeout=60,check=True);return json.loads(cp.stdout)

def main():
    p=argparse.ArgumentParser();p.add_argument('mode',choices=('audit','utm-audit','active-scan'));a=p.parse_args()
    if a.mode=='active-scan':print('BLOCKED: DAY03_MATRIX_INCOMPLETE; NO SCANNER ADMISSION');return 4
    if a.mode=='utm-audit':require(sys.platform=='darwin' and os.isatty(0) and os.isatty(1),'MAC_TTY_REQUIRED')
    with tempfile.TemporaryDirectory(prefix='day04_wp10_') as td:
        dest=pathlib.Path(td);restore(ROOT.parent,dest);m=verify_marker(ROOT.parent,dest)
        b=subprocess.run(CMD+[str(dest/'DAY04/day04.py'),'--mode','audit'],cwd=dest/'DAY04',capture_output=True,timeout=90,check=True)
        report={'baseline':json.loads(b.stdout),'nuclei':m,'active_scan':'NOT_RUN','general_scanner_admission':'BLOCKED','production':'BLOCKED/NO-GO','day03_matrix':'1/12','day05':'NOT_OPENED','stage71':'NOT_OPENED','new_pid_os_enforcement':'NOT_VERIFIED'}
        print(json.dumps(report,indent=2,sort_keys=True),flush=True)
        if a.mode=='audit':return 0
        # Original exact read-only route, original prompts, no scan or changes.
        out=pathlib.Path.home()/'Documents/CyberSecurity_2.0/EVIDENCE'/('DAY04_WP10_READONLY_'+uuid.uuid4().hex);out.mkdir(parents=True,mode=0o700)
        (out/'baseline.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
        try:rc=subprocess.run(['bash','Run_DAY04.command','utm-audit'],cwd=dest/'DAY04',timeout=900).returncode
        except subprocess.TimeoutExpired:rc=124
        except KeyboardInterrupt:rc=130
        (out/'audit_exitcode.txt').write_text(str(rc)+'\n');(out/'status.json').write_text(json.dumps({'remote_readonly_exit_code':rc,'remote_quiescence':'SEE_ORIGINAL_R31_EVIDENCE' if rc==0 else 'UNVERIFIED','active_scan':'NOT_RUN','admission':'BLOCKED','production':'BLOCKED/NO-GO'},sort_keys=True)+'\n')
        (out/'SHA256SUMS.txt').write_text(''.join(f'{sha(read(f))}  {f.name}\n' for f in sorted(out.iterdir())))
        archive=out.with_suffix('.zip')
        with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:
            for f in sorted(out.iterdir()):z.write(f,f.name)
        archive.with_suffix('.zip.sha256').write_text(f'{sha(read(archive))}  {archive.name}\n');print('WP10_READONLY_EVIDENCE='+str(archive));return rc
if __name__=='__main__':
    try:raise SystemExit(main())
    except (ValueError,OSError,zipfile.BadZipFile,subprocess.SubprocessError) as e:print('BLOCKED:',e,file=sys.stderr);raise SystemExit(4)
