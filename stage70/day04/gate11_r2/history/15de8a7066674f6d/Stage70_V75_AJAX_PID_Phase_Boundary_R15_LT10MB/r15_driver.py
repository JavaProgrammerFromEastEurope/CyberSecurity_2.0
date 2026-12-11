#!/usr/bin/env python3
"""R15 exact R14 ancestor: forensic-only precheck and same gated remote invocation."""
from __future__ import annotations
import argparse,hashlib,importlib,importlib.util,io,json,shutil,stat,sys,tempfile,zipfile
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parent
PARENT='Stage70_V75_DockerBridge_PID_Attribution_R14_LT10MB'
MAIN='r14_exact.zip'
QA='R14_QA_AND_EVIDENCE_IMMUTABLE.zip'
EVIDENCE='EVIDENCE(20261127-193133).zip'

def sha(raw):return hashlib.sha256(raw).hexdigest()

def verify_sources():
    manifest=ROOT/'R15_SOURCE_SHA256.json'
    if manifest.is_symlink() or not manifest.is_file():raise ValueError('R15_MANIFEST_NOT_REGULAR')
    m=json.loads(manifest.read_text('utf8'))
    if m.get('schema')!='stage70-r15-source-chain-v1':raise ValueError('R15_BAD_MANIFEST_SCHEMA')
    expected={
      MAIN:m['parent_r14_sha256'],
      QA:m['parent_r14_qa_sha256'],
      EVIDENCE:m['ubuntu_evidence_sha256']
    }
    for n,h in m['files'].items():expected[n]=h
    for n,h in expected.items():
        p=(ROOT/n) if n in (MAIN,*m['files'].keys()) else (ROOT.parent/n)
        if p.is_symlink() or not p.is_file() or sha(p.read_bytes())!=h:
            raise ValueError('R15_SOURCE_SHA256_MISMATCH:'+n)
    for name in (MAIN,QA,EVIDENCE):
        loc=(ROOT/name) if name==MAIN else ROOT.parent/name
        with zipfile.ZipFile(loc) as z:
            import r15_forensics
            r15_forensics.checked(z,max_entries=5000,max_member=80_000_000)
    if (ROOT/MAIN).stat().st_size>=10_000_000:raise ValueError('R15_PARENT_SIZE_INVALID')
    return m

def safe_extract_zip(z,dst):
    infos=z.infolist();total=0
    for i in infos:
        mode=(i.external_attr>>16)&65535
        p=PurePosixPath(i.filename)
        if p.is_absolute() or '..' in p.parts or '\\' in i.filename or stat.S_ISLNK(mode):
            raise ValueError('R15_UNSAFE_PARENT_PATH')
        if i.file_size>15_000_000:raise ValueError('R15_PARENT_EXPANSION_LIMIT')
        total+=i.file_size
        if total>35_000_000:raise ValueError('R15_PARENT_EXPANSION_LIMIT')
    for i in infos:
        dest=dst.joinpath(*PurePosixPath(i.filename).parts)
        if i.is_dir():dest.mkdir(parents=True,exist_ok=True);continue
        dest.parent.mkdir(parents=True,exist_ok=True)
        with z.open(i) as src,dest.open('xb') as out:shutil.copyfileobj(src,out)

def delegate(mode):
    """Restore parent into temporary directory; wrap only transient R14 runtime hook."""
    with tempfile.TemporaryDirectory(prefix='stage70_r15_pinned_r14_') as td:
        base=Path(td)
        for p in (ROOT/MAIN,ROOT.parent/QA):
            with zipfile.ZipFile(p) as z:safe_extract_zip(z,base)
        r14=base/PARENT
        if not r14.is_dir():raise ValueError('R15_PARENT_DIRECTORY_MISSING')
        sys.path.insert(0,str(r14))
        try:
            r14_inject=importlib.import_module('r14_inject')
            original=r14_inject.inject
            def wrapped(r9, parent_root):
                original(r9,parent_root)
                import r15_inject
                try:
                    r15_inject.inject(r9,ROOT)
                    print('[R15] temporary R14→R15 overlay installed',flush=True)
                except ValueError as e:
                    print('[R15] overlay refused: '+str(e),flush=True)
                    raise
            r14_inject.inject=wrapped
            spec=importlib.util.spec_from_file_location('r15_original_r14_driver',r14/'r14_driver.py')
            if not spec or not spec.loader:raise ValueError('R15_R14_DRIVER_IMPORT')
            module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
            return module.main(['--mode',mode])
        finally:
            sys.path.remove(str(r14))
            for name in ('r14_inject','r14_forensics','r13_inject'):
                sys.modules.pop(name,None)

def main(argv=None):
    pa=argparse.ArgumentParser(description='R15 read-only phase-boundary verification and inherited gate')
    pa.add_argument('--mode',choices=('integrity','audit','review','remote-audit','paired-diagnostic'),default='review')
    args=pa.parse_args(argv)
    verify_sources()
    print('[R15] SHA-256, CRC, exact R14 and immutable QA/EVIDENCE PASS',flush=True)
    if args.mode=='integrity':return 0
    import r15_forensics
    report=r15_forensics.inspect_evidence(ROOT.parent/EVIDENCE,deep=True)
    print('[R15_PHASE_BOUNDARY] '+json.dumps(report,sort_keys=True),flush=True)
    if args.mode=='audit':return 0
    # NEVER bypass R14/R13/R12/R10 R9 gate; no standalone bypass option.
    return delegate(args.mode)

if __name__=='__main__':
    try:raise SystemExit(main())
    except (ValueError,OSError,RuntimeError,zipfile.BadZipFile,KeyboardInterrupt) as e:
        print('[R15] BLOCKED '+type(e).__name__+': '+str(e),file=sys.stderr,flush=True)
        raise SystemExit(4)
