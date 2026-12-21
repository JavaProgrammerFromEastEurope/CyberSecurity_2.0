#!/usr/bin/env python3
"""Stage70 R17 safe facade, immutable R16 lineage and R15 production gate."""
from __future__ import annotations
import argparse,hashlib,json,shutil,stat,subprocess,sys,tempfile,zipfile
from pathlib import Path,PurePosixPath
from r17_evidence import checked,inspect_evidence
ROOT=Path(__file__).resolve().parent
PARENT='r16_exact.zip'
QA='R16_QA_AND_EVIDENCE_IMMUTABLE.zip'
EVIDENCE='EVIDENCE(20261127-204503).zip'
PARENT_DIR='Stage70_V75_AJAX_Phase_Finalization_R16_LT10MB'
FILENAMES={'README_RU.md','Run_Stage70_V75_AJAX_R17.command','r17_driver.py',
           'r17_evidence.py','r16_phase_final.py','r16_evidence.py','tests/test_r17.py'}

def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()

def integrity():
 p=ROOT/'R17_SOURCE_SHA256.json'
 if p.is_symlink() or not p.is_file():raise ValueError('R17_MANIFEST_ABSENT')
 m=json.loads(p.read_text(encoding='utf-8'))
 if (m.get('schema')!='stage70-r17-immutable-source-v1' or
     m.get('budgets')!=[256,384] or m.get('stage70')!='BLOCKED/NO-GO' or
     m.get('day04')!='NOT_RUN' or m.get('stage71')!='NOT_OPENED' or
     m.get('production')!='BLOCKED/NO-GO' or m.get('active_scan') is not False):
  raise ValueError('R17_MANIFEST_SCHEMA_OR_GATE')
 if set(m['files'])!=FILENAMES:raise ValueError('R17_SOURCE_FILESET_NOT_PINNED')
 expected={PARENT:m['exact_r16_sha256'],QA:m['exact_r16_qa_sha256'],EVIDENCE:m['evidence_sha256']}
 expected.update(m['files'])
 for name,expected_hash in expected.items():
  p=(ROOT.parent/name) if name in (QA,EVIDENCE) else ROOT/name
  if p.is_symlink() or not p.is_file() or sha(p)!=expected_hash:
   raise ValueError('R17_SHA256_MISMATCH:'+name)
  if name.endswith('.zip'):
   if p.stat().st_size>=10_000_000:raise ValueError('R17_ZIP_GE_10MB:'+name)
   with zipfile.ZipFile(p) as z:checked(z)
 # This redundant copy MUST equal the byte-for-byte R16 classifier and evidence auditor.
 with zipfile.ZipFile(ROOT/PARENT) as z:
  for f in ('r16_phase_final.py','r16_evidence.py'):
   matches=[n for n in z.namelist() if n.endswith('/'+f)]
   if len(matches)!=1 or hashlib.sha256(z.read(matches[0])).hexdigest()!=m['files'][f]:
    raise ValueError('R17_R16_SOURCE_COPY_MISMATCH:'+f)
 return m

def safe_extract(archive,out):
 with zipfile.ZipFile(archive) as z:
  checked(z)
  total=0
  for i in z.infolist():
   parts=PurePosixPath(i.filename)
   mode=(i.external_attr>>16)&65535
   if parts.is_absolute() or '..' in parts.parts or '\\' in i.filename or stat.S_ISLNK(mode):
    raise ValueError('R17_PARENT_ZIP_TRAVERSAL')
   total+=i.file_size
   if i.file_size>50_000_000 or total>140_000_000:raise ValueError('R17_EXTRACTION_BOUNDS')
  for i in z.infolist():
   p=out.joinpath(*PurePosixPath(i.filename).parts)
   if i.is_dir():p.mkdir(parents=True,exist_ok=True);continue
   p.parent.mkdir(parents=True,exist_ok=True)
   with z.open(i) as r,p.open('xb') as w:shutil.copyfileobj(r,w)

def delegate(mode):
 # R16 is an exact immutable parent; it delegates remote modes further to exact R15.
 with tempfile.TemporaryDirectory(prefix='r17_r16_verified_parent_') as td:
  out=Path(td)
  safe_extract(ROOT/PARENT,out)
  safe_extract(ROOT.parent/QA,out)
  parent=out/PARENT_DIR
  if not (parent/'r16_driver.py').is_file():raise ValueError('R17_MISSING_R16_DRIVER')
  return subprocess.call([sys.executable,'-W','error::ResourceWarning',
       '-W','error::DeprecationWarning','r16_driver.py','--mode',mode],cwd=parent)

def main(argv=None):
 a=argparse.ArgumentParser(description='R17 diagnostic-only immutable archive and evidence validator')
 a.add_argument('--mode',choices=('integrity','audit','review','remote-audit','paired-diagnostic'),default='review')
 args=a.parse_args(argv)
 integrity()
 print('[R17] immutable R16, all original lineage, source pins, evidence CRC/SHA-256 PASS',flush=True)
 if args.mode=='integrity':return 0
 result=inspect_evidence(ROOT.parent/EVIDENCE,deep=True)
 print('[R17_FINALIZED_EVIDENCE] '+json.dumps({
    'runs':[{'series':r['group'],'budget':r['pid_budget'],'error':r['vm_error'],
       'preflight_denials':r['r16_post_finalized']['preflight_denials'],
       'ajax_interval_denials':r['r16_post_finalized']['ajax_interval_denials'],
       'bridge_exit_128_count':len(r['docker_exit_128']),
       'matrix_counts':r['matrix']['counts']} for r in result['runs']],
    'causality':'NOT_PROVEN','matrix_gate':'BLOCKED_INCOMPLETE',
    'production':'BLOCKED/NO-GO'},sort_keys=True),flush=True)
 if args.mode=='audit':return 0
 if args.mode in ('remote-audit','paired-diagnostic'):
  print('[R17] Remote operation delegated to original R16→R15 gate. Manual operator admission unchanged.',flush=True)
 return delegate(args.mode)

if __name__=='__main__':
 try:raise SystemExit(main())
 except (ValueError,TypeError,KeyError,OSError,RuntimeError,zipfile.BadZipFile,KeyboardInterrupt) as e:
  print('[R17] BLOCKED '+type(e).__name__+': '+str(e),file=sys.stderr,flush=True)
  raise SystemExit(4)
