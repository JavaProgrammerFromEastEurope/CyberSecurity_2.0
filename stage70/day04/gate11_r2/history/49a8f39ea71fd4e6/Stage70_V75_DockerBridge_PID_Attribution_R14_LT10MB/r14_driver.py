#!/usr/bin/env python3
"""R14 immutable R13 wrapper. All remote work delegates to existing R13/R12 gate."""
from __future__ import annotations
import argparse,hashlib,importlib.util,io,json,os,shutil,stat,sys,tempfile,zipfile
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parent
PARENT_BASENAME='Stage70_V75_Firefox_PID_Independent_R13_R9_CrossCheck_LT10MB'
PART_0='r13_exact.part00'
PART_1='r13_exact.part01'
QA='R13_QA_AND_EVIDENCE_IMMUTABLE.zip'
LATEST='EVIDENCE(20261127-183739).zip'

def sha(raw):return hashlib.sha256(raw).hexdigest()

def files_and_parent():
    m=json.loads((ROOT/'R14_SOURCE_SHA256.json').read_text('utf8'))
    if m.get('schema')!='stage70-r14-sources-v1':raise ValueError('R14_MANIFEST_SCHEMA')
    for n,h in m['files'].items():
        p=ROOT/n
        if p.is_symlink() or not p.is_file() or sha(p.read_bytes())!=h:
            raise ValueError('R14_HASH_OR_FILE_MISMATCH:'+n)
    raw=(ROOT/PART_0).read_bytes()+(ROOT.parent/PART_1).read_bytes()
    if len(raw)!=m['r13_exact_size'] or sha(raw)!=m['r13_exact_sha256']:
        raise ValueError('R14_R13_IMMUTABLE_PARENT_SHA_MISMATCH')
    qa=ROOT.parent/QA
    evidence=ROOT.parent/LATEST
    for p,d in [(qa,m['r13_qa_sha256']),(evidence,m['latest_evidence_sha256'])]:
        if p.is_symlink() or not p.is_file() or sha(p.read_bytes())!=d:
            raise ValueError('R14_REQUIRED_IMMUTABLE_ARCHIVE_MISMATCH:'+p.name)
    for blob in (raw,qa.read_bytes(),evidence.read_bytes()):
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            if z.testzip() is not None or len(z.namelist())!=len(set(z.namelist())):
                raise ValueError('R14_PARENT_ARCHIVE_CRC')
    return raw,qa

def extract_safe(z,dst):
    total=0
    for info in z.infolist():
        p=PurePosixPath(info.filename)
        mode=(info.external_attr>>16)&65535
        if (p.is_absolute() or '..' in p.parts or '\\' in info.filename or
            stat.S_ISLNK(mode) or stat.S_IFMT(mode) not in (0,stat.S_IFDIR,stat.S_IFREG)):
            raise ValueError('R14_UNSAFE_PARENT_MEMBER')
        total+=info.file_size
        if total>50_000_000 or info.file_size>15_000_000:
            raise ValueError('R14_EXPANSION_LIMIT')
    for info in z.infolist():
        dest=dst.joinpath(*PurePosixPath(info.filename).parts)
        if info.is_dir():dest.mkdir(parents=True,exist_ok=True);continue
        dest.parent.mkdir(parents=True,exist_ok=True)
        with z.open(info) as inp,dest.open('xb') as out:shutil.copyfileobj(inp,out)

def delegate(raw,qa,mode):
    with tempfile.TemporaryDirectory(prefix='stage70_r14_exact_r13_') as td:
        base=Path(td)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:extract_safe(z,base)
        with zipfile.ZipFile(qa) as z:extract_safe(z,base)
        orig=base/PARENT_BASENAME
        sys.path.insert(0,str(orig))
        try:
            import r13_inject
            r13_original=r13_inject.inject
            def wrapped(r9,root):
                r13_original(r9,root)
                import r14_inject
                r14_inject.inject(r9,ROOT)
            r13_inject.inject=wrapped
            spec=importlib.util.spec_from_file_location('r14_pinned_r13_driver',orig/'r13_driver.py')
            if spec is None or spec.loader is None:raise ValueError('R14_R13_IMPORT_ERROR')
            mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
            mod.verify()
            return mod.main(['--mode',mode])
        finally:
            sys.path.remove(str(orig))
            if 'r13_inject' in sys.modules:sys.modules.pop('r13_inject',None)

def main(argv=None):
    pa=argparse.ArgumentParser(description='R14 read-only Docker bridge and PID evidence; inherited gated VM runner')
    pa.add_argument('--mode',choices=('integrity','audit','review','remote-audit','paired-diagnostic'),default='review')
    args=pa.parse_args(argv)
    raw,qa=files_and_parent()
    print('[R14] exact R13 ZIP + QA, SHA-256, CRC and local overlay source PASS',flush=True)
    if args.mode=='integrity':return 0
    import r14_forensics
    report=r14_forensics.inspect_evidence(ROOT.parent/LATEST)
    print('[R14_ATTRIBUTION] '+json.dumps(report,sort_keys=True),flush=True)
    if args.mode=='audit':return 0
    # No R14 remote capability whatsoever: the same gated R13/R12 is delegated.
    return delegate(raw,qa,args.mode)

if __name__=='__main__':
    try:raise SystemExit(main())
    except (ValueError,OSError,RuntimeError,zipfile.BadZipFile,KeyboardInterrupt) as e:
        print('[R14] BLOCKED '+type(e).__name__+': '+str(e),file=sys.stderr,flush=True)
        raise SystemExit(4)
