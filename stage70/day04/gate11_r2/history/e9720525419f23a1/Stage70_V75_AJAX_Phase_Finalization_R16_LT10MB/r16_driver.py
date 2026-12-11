#!/usr/bin/env python3
"""R16 source-pinned forensic reconciliation and untouched R15 delegate."""
from __future__ import annotations
import argparse,hashlib,json,shutil,stat,subprocess,sys,tempfile,zipfile
from pathlib import Path,PurePosixPath
from r16_evidence import checked,inspect_evidence
ROOT=Path(__file__).resolve().parent
PARENT='r15_exact.zip'
QA='R15_QA_AND_EVIDENCE_IMMUTABLE.zip'
EVIDENCE='EVIDENCE(20261127-200004).zip'
PARENT_DIR='Stage70_V75_AJAX_PID_Phase_Boundary_R15_LT10MB'

def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()

def integrity():
 p=ROOT/'R16_SOURCE_SHA256.json'
 if p.is_symlink() or not p.is_file():raise ValueError('R16_SOURCE_MANIFEST_ABSENT')
 m=json.loads(p.read_text('utf8'))
 if (m.get('schema')!='stage70-r16-exact-source-v1' or
     m.get('budgets')!=[256,384] or m.get('stage70')!='BLOCKED/NO-GO'):
     raise ValueError('R16_MANIFEST_SCHEMA_OR_GATE')
 expected={PARENT:m['exact_r15_sha256'],QA:m['exact_r15_qa_sha256'],EVIDENCE:m['evidence_sha256']}
 expected.update(m['files'])
 if set(m['files'])!={'README_RU.md','Run_Stage70_V75_AJAX_R16.command',
    'r16_driver.py','r16_evidence.py','r16_phase_final.py'}:
    raise ValueError('R16_SOURCE_FILESET_NOT_PINNED')
 for name,expected_hash in expected.items():
  p=(ROOT.parent/name) if name in (QA,EVIDENCE) else ROOT/name
  if (p.is_symlink() or not p.is_file() or sha(p)!=expected_hash):
   raise ValueError('R16_HASH_MISMATCH:'+name)
  if name.endswith('.zip'):
   if p.stat().st_size>=10_000_000:raise ValueError('R16_ARCHIVE_SIZE_LIMIT:'+name)
   with zipfile.ZipFile(p) as z:checked(z,max_entries=4000,max_member=60_000_000)
 return m

def extract(z,out):
 members=z.infolist();expanded=0
 for member in members:
  f=PurePosixPath(member.filename);mode=(member.external_attr>>16)&65535
  if f.is_absolute() or '..' in f.parts or '\\' in member.filename or stat.S_ISLNK(mode):
   raise ValueError('R16_UNSAFE_PARENT_ARCHIVE')
  expanded+=member.file_size
  if member.file_size>50_000_000 or expanded>100_000_000:raise ValueError('R16_PARENT_UNPACK_BOUNDS')
 for member in members:
  p=out.joinpath(*PurePosixPath(member.filename).parts)
  if member.is_dir():p.mkdir(parents=True,exist_ok=True);continue
  p.parent.mkdir(parents=True,exist_ok=True)
  with z.open(member) as r,p.open('xb') as w:shutil.copyfileobj(r,w)

def delegate(mode):
 """All remote modes handled solely by unchanged, hash-verified R15 gate."""
 with tempfile.TemporaryDirectory(prefix='r16_exact_r15_unmodified_') as td:
  root=Path(td)
  for archive in (ROOT/PARENT,ROOT.parent/QA):
   with zipfile.ZipFile(archive) as z:extract(z,root)
  parent=root/PARENT_DIR
  if not (parent/'r15_driver.py').is_file():raise ValueError('R16_PARENT_RUNNER_MISSING')
  # The original R15 driver invokes all inherited fail-closed controls.
  return subprocess.call([sys.executable,'r15_driver.py','--mode',mode],cwd=parent)

def main(argv=None):
 parser=argparse.ArgumentParser(description='R16 post-final evidence classifier; R15 remote gate unchanged')
 parser.add_argument('--mode',choices=('integrity','audit','review','remote-audit','paired-diagnostic'),default='review')
 a=parser.parse_args(argv)
 integrity()
 print('[R16] R15 exact ZIP and QA, latest evidence, source hashes and ZIP CRC PASS',flush=True)
 if a.mode=='integrity':return 0
 report=inspect_evidence(ROOT.parent/EVIDENCE,deep=True)
 print('[R16_FINALIZED_EVIDENCE] '+json.dumps({
    'matrix':{k:v for k,v in report['matrix'].items() if k!='cells'},
    'trials':[{'trial':t['trial'],'r15':t['original_r15'],'r16_finalized':t['r16_post_finalized']['status'],
              'preflight_denials':t['r16_post_finalized']['preflight_denials'],
              'ajax_denials':t['r16_post_finalized']['ajax_interval_denials'],
              'verified_urls':t['ajax_url_count'],'second_passive':t['second_passive_verified']}
              for t in report['trials']],
    'causality':'NOT_PROVEN','production':'BLOCKED/NO-GO'},sort_keys=True),flush=True)
 if a.mode=='audit':return 0
 if a.mode in ('remote-audit','paired-diagnostic'):
  print('[R16] Remote actions only via original R15 gate; no changes to A=256/B=384, consent, sandbox or scope',flush=True)
 return delegate(a.mode)

if __name__=='__main__':
 try:raise SystemExit(main())
 except (ValueError,OSError,RuntimeError,zipfile.BadZipFile,KeyboardInterrupt) as e:
  print('[R16] BLOCKED '+type(e).__name__+': '+str(e),file=sys.stderr,flush=True)
  raise SystemExit(4)
