#!/usr/bin/env python3
"""R18 immutable R17 facade; all remote actions delegated unchanged to R17→R15."""
from __future__ import annotations
import argparse,hashlib,json,shutil,subprocess,sys,tempfile,zipfile
from pathlib import Path,PurePosixPath
from r18_evidence import checked,inspect_evidence,sha_file
ROOT=Path(__file__).resolve().parent
PARENT='r17_exact.zip'
PARENT_DIR='Stage70_V75_WebDriver_AJAX_PID_Failure_Attribution_R17_LT10MB'
QA='R17_QA_AND_EVIDENCE_IMMUTABLE.zip'
EVIDENCE='EVIDENCE(20261127-210534).zip'
FILES={'README_RU.md','Run_Stage70_V75_AJAX_R18.command','r18_driver.py',
       'r18_evidence.py','r18_phase.py','r16_phase_final.py','tests/test_r18.py'}

def integrity():
 p=ROOT/'R18_SOURCE_SHA256.json'
 if p.is_symlink() or not p.is_file():raise ValueError('R18_MANIFEST_MISSING')
 m=json.loads(p.read_text(encoding='utf-8'))
 if (m.get('schema')!='stage70-r18-immutable-source-v1' or m.get('budgets')!=[256,384] or
     m.get('stage70')!='BLOCKED/NO-GO' or m.get('production')!='BLOCKED/NO-GO' or
     m.get('day04')!='NOT_RUN' or m.get('stage71')!='NOT_OPENED' or
     m.get('active_scan') is not False or set(m.get('files',{}))!=FILES):
  raise ValueError('R18_MANIFEST_SCHEMA_OR_GATE')
 pins={PARENT:m['exact_r17_sha256'],QA:m['exact_r17_qa_sha256'],EVIDENCE:m['evidence_sha256']}
 pins.update(m['files'])
 for name,expected in pins.items():
  q=ROOT.parent/name if name in (QA,EVIDENCE) else ROOT/name
  if q.is_symlink() or not q.is_file() or sha_file(q)!=expected:raise ValueError('R18_SHA256_MISMATCH:'+name)
  if name.endswith('.zip'):
   if q.stat().st_size>=10_000_000:raise ValueError('R18_ZIP_GE_10MB:'+name)
   with zipfile.ZipFile(q) as z:checked(z)
 with zipfile.ZipFile(ROOT/PARENT) as z:
  found=[n for n in z.namelist() if n.endswith('/r16_phase_final.py')]
  if len(found)!=1 or hashlib.sha256(z.read(found[0])).hexdigest()!=m['files']['r16_phase_final.py']:
   raise ValueError('R18_R16_SOURCE_COPY_MISMATCH')
 return m

def safe_extract(path,dest):
 with zipfile.ZipFile(path) as z:
  checked(z)
  for item in z.infolist():
   p=dest.joinpath(*PurePosixPath(item.filename).parts)
   if item.is_dir():p.mkdir(parents=True,exist_ok=True);continue
   p.parent.mkdir(parents=True,exist_ok=True)
   with z.open(item) as rd,p.open('xb') as wr:shutil.copyfileobj(rd,wr)

def delegate(mode):
 with tempfile.TemporaryDirectory(prefix='r18_immutable_r17_') as td:
  dest=Path(td)
  safe_extract(ROOT/PARENT,dest)
  safe_extract(ROOT.parent/QA,dest)
  parent=dest/PARENT_DIR
  if not (parent/'r17_driver.py').is_file():raise ValueError('R18_PARENT_DRIVER_MISSING')
  print('[R18] delegating to exact R17→R16→R15 runner, same manual lab gate',flush=True)
  return subprocess.call([sys.executable,'-W','error::ResourceWarning',
    '-W','error::DeprecationWarning','r17_driver.py','--mode',mode],cwd=parent)

def main(argv=None):
 ap=argparse.ArgumentParser(description='Stage70 V75 R18 immutable read-only PID consistency analysis')
 ap.add_argument('--mode',choices=('integrity','audit','review','remote-audit','paired-diagnostic'),default='review')
 a=ap.parse_args(argv)
 integrity()
 print('[R18] source, original R17, R17 QA, newest evidence SHA-256 + ZIP CRC PASS',flush=True)
 if a.mode=='integrity':return 0
 findings=inspect_evidence(ROOT.parent/EVIDENCE,deep=True)
 compact={'raw_pid_preflight':findings['r18']['raw_preflight_denials'],
    'raw_pid_ajax':findings['r18']['raw_ajax_interval_denials'],
    'counter_boundary':findings['r18']['pid_boundary_consistency'],
    'r16_original':findings['original_r16'],
    'ajax_urls':findings['ajax_verified_urls'],
    'matrix':findings['matrix']['counts'],
    'causality':'NOT_PROVEN','production':'BLOCKED/NO-GO'}
 print('[R18_EVIDENCE] '+json.dumps(compact,sort_keys=True),flush=True)
 if a.mode=='audit':return 0
 if a.mode in ('remote-audit','paired-diagnostic'):
  print('[R18] remote action uses the exact inherited R17→R15 admission; does not automate READONLY/APPLY/256/384/LAB/SNAPSHOT/YES.',flush=True)
 return delegate(a.mode)

if __name__=='__main__':
 try:raise SystemExit(main())
 except (ValueError,TypeError,KeyError,OSError,RuntimeError,zipfile.BadZipFile,KeyboardInterrupt) as ex:
  print('[R18] BLOCKED '+type(ex).__name__+': '+str(ex),file=sys.stderr,flush=True)
  raise SystemExit(4)
