#!/usr/bin/env python3
"""Fail-closed R13 verification and immutable-R12 delegation to VM runner."""
from __future__ import annotations
import argparse,hashlib,importlib.util,io,json,os,sys,tempfile,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
PARENT_NAME='Stage70_V75_PID_AJAX_Temporal_Candidate_R12_LT10MB.zip'


def sha(b):return hashlib.sha256(b).hexdigest()
def verify():
    m=json.loads((ROOT/'R13_MANIFEST.json').read_text('utf-8'))
    for n,h in m['files'].items():
        p=ROOT/n
        if p.is_symlink() or not p.is_file() or sha(p.read_bytes())!=h:
            raise ValueError('R13_SOURCE_OR_PART_SHA_MISMATCH:'+n)
    p0=(ROOT/'r12_exact.part00').read_bytes();p1=(ROOT/'r12_exact.part01').read_bytes()
    raw=p0+p1
    if len(raw)!=m['r12_size'] or sha(raw)!=m['r12_sha256']:
        raise ValueError('R13_R12_BYTE_EXACT_PARENT_MISMATCH')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        if z.testzip() is not None or len(z.namelist())!=len(set(z.namelist())):
            raise ValueError('R13_R12_PARENT_CRC_INVALID')
    return raw

def main(argv=None):
    ap=argparse.ArgumentParser()
    ap.add_argument('--mode',choices=('integrity','audit','review','remote-audit','paired-diagnostic'),default='review')
    args=ap.parse_args(argv);raw=verify()
    print('[R13] R12 exact byte restoration, SHA-256, CRC, R13 overlay hashes PASS',flush=True)
    if args.mode=='integrity':return 0
    import r13_evidence
    evidence=ROOT.parent/'EVIDENCE(20261127-181307).zip'
    if evidence.is_symlink() or not evidence.is_file():
        if args.mode!='review':raise ValueError('R13_LATEST_EVIDENCE_REQUIRED')
        print('[R13] latest evidence absent: REVIEW ONLY',flush=True)
    else:
        d=r13_evidence.inspect_evidence(evidence)
        if d['source_sha256']!=json.loads((ROOT/'R13_MANIFEST.json').read_text())['latest_evidence_sha256']:
            raise ValueError('R13_EVIDENCE_PIN_MISMATCH')
        print('[R13_INDEPENDENT] '+json.dumps({'summary_count':len(d['summaries']),
          'sha256_sidecars_verified':d['sha256_sidecars_verified'],
          'nested_zip_crc_pass':d['nested_zip_crc_pass'],
          'latest':d['summaries'][-1], 'causality':'NOT_PROVEN'},sort_keys=True),flush=True)
    import r13_r9_crosscheck
    r9ev=ROOT.parent/'EVIDENCE(20261127-151621)_R9_ORIGINAL.zip'
    if not r9ev.is_file() or r9ev.is_symlink():
        raise ValueError('R13_R9_HISTORIC_EVIDENCE_REQUIRED')
    r9zip=ROOT.parent/'Stage70_V75_AJAX_MessageID_Resolution_R9_LT10MB.zip'
    comparison=r13_r9_crosscheck.inspect(r9ev,r9zip)
    print('[R13_R9_CROSSCHECK] '+json.dumps({k:v for k,v in comparison.items() if k!='rows'},sort_keys=True),flush=True)
    if args.mode=='audit':return 0
    with tempfile.TemporaryDirectory(prefix='r13_exact_r12_') as td:
        base=Path(td)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            z.extractall(base)
        qa=ROOT.parent/'R12_QA_AND_EVIDENCE_IMMUTABLE.zip'
        if qa.is_symlink() or not qa.is_file() or sha(qa.read_bytes())!=json.loads((ROOT/'R13_MANIFEST.json').read_text())['r12_qa_sha256']:
            raise ValueError('R13_R12_ORIGINAL_QA_REQUIRED')
        with zipfile.ZipFile(qa) as z:
            z.extractall(base)
        # Preserve exact historical evidence expected by R12 in the temporary parent directory.
        for filename in ['EVIDENCE(20261127-145844).zip','EVIDENCE(20261127-151621).zip',
                         'EVIDENCE(20261127-154255).zip','EVIDENCE(20261127-163907).zip']:
            old=base/filename
            if not old.is_file():raise ValueError('R13_HISTORICAL_R12_EVIDENCE_MISSING:'+filename)
        project=base/'Stage70_V75_PID_AJAX_Temporal_Candidate_R12_LT10MB'
        sys.path.insert(0,str(project));sys.path.insert(0,str(ROOT))
        try:
            spec=importlib.util.spec_from_file_location('r13_verified_r12',project/'r12_driver.py')
            if spec is None or spec.loader is None:raise ValueError('R13_R12_IMPORT_FAILED')
            mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
            if args.mode in ('remote-audit','paired-diagnostic','review'):
                orig=mod.inject_r12
                def add_r13(r9):
                    orig(r9)
                    from r13_inject import inject
                    inject(r9,ROOT)
                mod.inject_r12=add_r13
            code=mod.main(['--mode',args.mode]);return code
        finally:
            sys.path=sys.path[2:]

if __name__=='__main__':
    try:raise SystemExit(main())
    except (ValueError,OSError,RuntimeError,zipfile.BadZipFile,KeyboardInterrupt) as e:
        print('[R13] BLOCKED '+type(e).__name__+': '+str(e),file=sys.stderr,flush=True)
        raise SystemExit(4)
