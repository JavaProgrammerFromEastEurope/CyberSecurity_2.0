#!/usr/bin/env python3
"""Stage70 R9: immutable R8 lineage with strict AJAX ID->URL resolution.

Read-only ZAP core.view.message lookup is applied only to a VERIFIED TEMP COPY.
Original evidence archives remain outside the under-10MB package, identified
by their SHA-256. No remote execution in review/integrity/audit mode.
"""
from __future__ import annotations
import argparse,hashlib,importlib.util,json,os,shutil,stat,sys,tempfile,zipfile
from pathlib import Path,PurePosixPath
from r9_inner_patch import patch_r8_copy

ROOT=Path(__file__).resolve().parent
R8_NAME='Stage70_V75_PID_Window_Causality_BControl_R8_LT10MB.zip'
R8_DIR='Stage70_V75_PID_Window_Causality_BControl_R8_LT10MB'
PIN_R8='702b3720f614ee5781ddb6de8a25eb3b2c674497b68b13be701a321fc814b5dc'
PIN_R9_EVIDENCE='2d17dfc9806c0fa2ad534dad057a2080951457c6c82161021b42967d2728dd80'

def sha_file(path):
 h=hashlib.sha256()
 with path.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()

def integrity():
 p=ROOT/'originals'/R8_NAME
 if p.is_symlink() or not p.is_file() or sha_file(p)!=PIN_R8:raise ValueError('R9_IMMUTABLE_R8_MISMATCH')
 m=ROOT/'R9_SOURCE_SHA256.json';d=json.loads(m.read_text('utf-8'))
 if d.get('schema')!='stage70-r9-pinned-source-manifest-v1':raise ValueError('R9_MANIFEST_SCHEMA')
 for name,digest in d.get('files',{}).items():
  member=ROOT/name
  if '..' in Path(name).parts or member.is_symlink() or not member.is_file() or sha_file(member)!=digest:
   raise ValueError('R9_SOURCE_HASH_MISMATCH:'+name)
 with zipfile.ZipFile(p) as z:
  if z.testzip() is not None or len(z.namelist())!=len(set(z.namelist())):
   raise ValueError('R9_R8_ORIGINAL_ZIP_BAD')
 return True

def extract_r8(target):
 p=ROOT/'originals'/R8_NAME
 total=0;seen=set()
 with zipfile.ZipFile(p) as z:
  for i in z.infolist():
   n=PurePosixPath(i.filename);mode=(i.external_attr>>16)&65535
   if (n.is_absolute() or len(n.parts)<2 or n.parts[0]!=R8_DIR or
       '..' in n.parts or '\\' in i.filename or i.filename in seen or
       stat.S_ISLNK(mode) or stat.S_IFMT(mode) not in (0,stat.S_IFREG,stat.S_IFDIR)):
    raise ValueError('R9_R8_ZIP_UNSAFE_MEMBER')
   seen.add(i.filename);total+=i.file_size
   if total>60_000_000 or i.file_size>50_000_000:raise ValueError('R9_R8_ZIP_SIZE_LIMIT')
  for i in z.infolist():
   f=target.joinpath(*PurePosixPath(i.filename).parts)
   if i.is_dir():f.mkdir(parents=True,exist_ok=True);continue
   f.parent.mkdir(parents=True,exist_ok=True)
   with z.open(i) as src,f.open('xb') as out:shutil.copyfileobj(src,out)
   if f.suffix=='.command':f.chmod(0o700)
 return target/R8_DIR

def run_inner(mode,r8_evidence=None):
 with tempfile.TemporaryDirectory(prefix='stage70_r9_immutable_copy_') as td:
  r8=extract_r8(Path(td))
  for name in ('r9_inner_patch.py','r9_runtime_patch.py'):
   shutil.copyfile(ROOT/name,r8/name)
  report=patch_r8_copy(r8)
  print('[R9_PATCH] Verified temporary R8 copy; original unchanged; strict ZAP message lookup only',flush=True)
  old_path=sys.path[:];sys.path.insert(0,str(r8))
  try:
   spec=importlib.util.spec_from_file_location('r9_verified_r8_launcher',r8/'r8_launcher.py')
   if spec is None or spec.loader is None:raise ValueError('R9_R8_IMPORT_FAILED')
   mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
   mod.integrity()
   if mode in ('remote-audit','b-control'):
    # The original R8 performed its SHA-pinned A=256 evidence audit
    # BEFORE allowing any Ubuntu interaction. Preserve that admission gate.
    if r8_evidence is None:raise ValueError('R9_R8_EVIDENCE_REQUIRED_FOR_REMOTE')
    auditor_spec=importlib.util.spec_from_file_location('r9_verified_r8_auditor',r8/'r8_evidence_audit.py')
    if auditor_spec is None or auditor_spec.loader is None:
     raise ValueError('R9_R8_AUDITOR_UNAVAILABLE')
    auditor=importlib.util.module_from_spec(auditor_spec)
    auditor_spec.loader.exec_module(auditor)
    prior=auditor.audit(Path(r8_evidence))
    print('[R9_R8_EVIDENCE] Original R8 SHA-pinned A=256 audit PASS before any SSH',flush=True)
   return mod.run_inner(mode)
  finally:sys.path[:]=old_path

def evidence_audit(path):
 from io import BytesIO
 import re
 p=Path(path)
 if p.is_symlink() or not p.is_file() or sha_file(p)!=PIN_R9_EVIDENCE:
  raise ValueError('R9_LATEST_EVIDENCE_SHA256_MISMATCH')
 sidecar_count=0;nested_zip_count=0;bad=[]
 with zipfile.ZipFile(p) as z:
  if z.testzip() is not None or len(z.namelist())!=len(set(z.namelist())):
   raise ValueError('R9_OUTER_EVIDENCE_CRC_OR_DUPLICATE')
  info={v.filename for v in z.infolist() if not v.is_dir()}
  for name in sorted(info):
   if name.startswith('__MACOSX/') or '/._' in name:continue
   if name.endswith('.zip.sha256'):
    sidecar_count+=1;target=name[:-7];line=z.read(name).decode('utf-8','strict').strip()
    m=re.fullmatch(r'([a-f0-9]{64})\s+\*?([^\n]+)',line)
    if target not in info or not m or m.group(2).strip()!=target.rsplit('/',1)[-1] or hashlib.sha256(z.read(target)).hexdigest()!=m.group(1):bad.append('SIDECAR')
   elif name.endswith('.zip'):
    nested_zip_count+=1
    with zipfile.ZipFile(BytesIO(z.read(name))) as inner:
     if inner.testzip() is not None:bad.append('NESTED_CRC')
  if bad:raise ValueError('R9_EVIDENCE_INTEGRITY_FAILED')
 return {'schema':'stage70-r9-real-user-evidence-audit-v1','sha256':PIN_R9_EVIDENCE,
         'sidecars_verified':sidecar_count,'nested_zip_crc_verified':nested_zip_count,
         'production':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED'}

def main(argv=None):
 ap=argparse.ArgumentParser(description='R9 AJAX HTTP message ID safe resolution; Stage70 only')
 ap.add_argument('--mode',choices=('integrity','audit','review','remote-audit','b-control'),default='review')
 ap.add_argument('--evidence',type=Path,default=ROOT.parent/'EVIDENCE(20261127-151621).zip')
 ap.add_argument('--r8-evidence',type=Path,default=ROOT.parent/'EVIDENCE(20261127-145844).zip')
 a=ap.parse_args(argv)
 integrity();print('[R9_SOURCE] original R8 SHA256/CRC, R9 source hashes PASS',flush=True)
 if a.mode=='integrity':return 0
 if a.mode=='audit':print(json.dumps(evidence_audit(a.evidence),indent=2,sort_keys=True));return 0
 if a.evidence.exists():
  print('[R9_EVIDENCE] '+json.dumps(evidence_audit(a.evidence),sort_keys=True),flush=True)
 else:
  print('[R9_EVIDENCE] Latest evidence not present here; immutable SHA-256 pinned. This is NOT a fresh Ubuntu result.',flush=True)
 if a.mode=='b-control':
  print('[R9] Diagnostic B=384 only. Inherited LAB/SNAPSHOT/YES and remote quiescence required; result MUST remain BLOCKED.',flush=True)
 return run_inner(a.mode,a.r8_evidence)

if __name__=='__main__':
 try:raise SystemExit(main())
 except (ValueError,OSError,RuntimeError,zipfile.BadZipFile,KeyboardInterrupt) as e:
  print('[R9] BLOCKED: '+type(e).__name__+': '+str(e),file=sys.stderr,flush=True)
  raise SystemExit(4)
