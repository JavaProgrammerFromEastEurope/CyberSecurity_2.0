#!/usr/bin/env python3
"""Stage70 R12: preserve exact R11 and add evidence-gated A-phase candidate.

Diagnostic ONLY: A-phase PID/AJAX temporal association permits collecting a B
counterpart under all existing consent, sandbox and scope gates. It cannot prove
causality or open production, DAY-04 or Stage71.
"""
from __future__ import annotations
import argparse,hashlib,importlib.util,io,json,lzma,os,re,shutil,stat,sys,tempfile,zipfile
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parent
PARENT='r11_original.zip.xz'
PARENT_SHA='1f51162be0d3c233652d2186417363baaf74a4e7ff9300ab91ba81bd276edb2d'
CURRENT_NAME='EVIDENCE(20261127-163907).zip'
CURRENT_SHA='b1d2864190202cd5d3fa566ece6069d408e5d8260ab80563916df0551f5d8573'
HISTORICAL={'EVIDENCE(20261127-161539).zip':'d8c16a53f9ae6fbe21c555a0c11b4ef93c6d99eb1ac8faace7331ec70b578d02',
 'EVIDENCE(20261127-154255).zip':'65d62a5d4d426021a703261167fdb48a17b51c6ddf958a95f49f81a5a30b0093',
 'EVIDENCE(20261127-151621).zip':'2d17dfc9806c0fa2ad534dad057a2080951457c6c82161021b42967d2728dd80',
 'EVIDENCE(20261127-145844).zip':'914bf0d866ce907a22a13c78d496e526fcb8cb30b4e704d82fee955b8e639687'}

def sha(raw):return hashlib.sha256(raw).hexdigest()
def digest(path):
 h=hashlib.sha256()
 with path.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()

def integrity():
 p=ROOT/PARENT
 if p.is_symlink() or not p.is_file():raise ValueError('R12_IMMUTABLE_R11_NOT_FOUND')
 manifest=json.loads((ROOT/'R12_SOURCE_SHA256.json').read_text('ascii'))
 if manifest.get('schema')!='stage70-r12-source-manifest-v1':
  raise ValueError('R12_SOURCE_MANIFEST_SCHEMA')
 for n,expected in manifest['files'].items():
  f=ROOT/n
  if '..' in Path(n).parts or f.is_symlink() or not f.is_file() or digest(f)!=expected:
   raise ValueError('R12_SOURCE_SHA256_MISMATCH:'+n)
 raw=lzma.decompress(p.read_bytes())
 if len(raw)!=9_999_111 or sha(raw)!=PARENT_SHA:
  raise ValueError('R12_ORIGINAL_R11_BYTE_EXACT_MISMATCH')
 with zipfile.ZipFile(io.BytesIO(raw)) as z:
  if z.testzip() is not None or len(z.namelist())!=len(set(z.namelist())):
   raise ValueError('R12_ORIGINAL_R11_ZIP_CRC')
 return raw

def _status_from_evidence(path):
 if path.is_symlink() or not path.is_file() or digest(path)!=CURRENT_SHA:
  raise ValueError('R12_CURRENT_EVIDENCE_SHA256_MISMATCH')
 with zipfile.ZipFile(path) as z:
  if z.testzip() is not None or len(z.namelist())!=len(set(z.namelist())):
   raise ValueError('R12_EVIDENCE_ZIP_CRC_OR_DUPLICATES')
  names={n for n in z.namelist() if not n.endswith('/')}
  sha_count=zip_count=0
  for n in names:
   if n.endswith('.zip.sha256'):
    target=n[:-7]
    m=re.fullmatch(r'([a-f0-9]{64})\s+\*?([^\n]+)',z.read(n).decode('utf-8','strict').strip())
    if target not in names or not m or m.group(2).strip()!=target.split('/')[-1] or sha(z.read(target))!=m.group(1):
     raise ValueError('R12_EVIDENCE_NESTED_SHA_MISMATCH')
    sha_count+=1
   if n.endswith('.zip'):
    with zipfile.ZipFile(io.BytesIO(z.read(n))) as inner:
     if inner.testzip() is not None:raise ValueError('R12_NESTED_CRC_FAILED')
    zip_count+=1
  base='EVIDENCE/ZAP_FOCUSED_MAC_V75_PID_AB_20261127T163534Z/'
  summary=json.loads(z.read(base+'V75_AB_SUMMARY.json'))
  if (summary.get('status')!='BLOCKED' or len(summary.get('trials',[]))!=1 or
      summary['trials'][0].get('arm')!='A' or
      summary['trials'][0].get('vm_exit_code')!=4 or
      summary.get('reason')!='R10_NEGATIVE_PID_PROOF_UNVERIFIED_STOP_R1_A'):
   raise ValueError('R12_EXPECTED_R11_FAILCLOSED_AB_MISSING')
  vm=next((n for n in names if n.startswith(base+'R1_A/') and n.endswith('.zip')
           and '/stage70_zap_focused_' in n),None)
  if vm is None:raise ValueError('R12_R11_VM_EVIDENCE_MISSING')
  with zipfile.ZipFile(io.BytesIO(z.read(vm))) as inner:
   f=next((n for n in inner.namelist() if n.endswith('ZAP_FOCUSED_STATUS.json')),None)
   if f is None:raise ValueError('R12_VM_STATUS_NOT_FOUND')
   status=json.loads(inner.read(f))
  return summary,status,sha_count,zip_count

def audit(path):
 summary,status,sha_count,zip_count=_status_from_evidence(Path(path))
 import r12_phase_candidate as gate
 a=gate.r12_temporal_candidate(status,1,status.get('error'))
 if a is None:raise ValueError('R12_TEMPORAL_CANDIDATE_EVIDENCE_UNVERIFIED')
 return {'schema':'stage70-r12-pid-ajax-phase-correlation-audit-v1',
         'sha256':CURRENT_SHA,'sidecars_verified':sha_count,'nested_zip_crc':zip_count,
         'r11_trial_count':len(summary['trials']),'observed_cells':len(summary['cells']),
         'r11_run':'R1_A_BLOCKED','r12_A_exploration_candidate':a,
         'causality':'NOT_PROVEN','B_in_this_trial':'NOT_RUN',
         '24_cell_gate':'INCOMPLETE','production':'BLOCKED/NO-GO',
         'day04':'NOT_RUN','stage71':'NOT_OPENED'}

def extract_parent(raw,dst):
 with zipfile.ZipFile(io.BytesIO(raw)) as z:
  total=0
  for info in z.infolist():
   q=PurePosixPath(info.filename);mode=(info.external_attr>>16)&65535
   if (q.is_absolute() or not q.parts or q.parts[0]!='Stage70_V75_R11' or
       '..' in q.parts or '\\' in info.filename or stat.S_ISLNK(mode) or
       stat.S_IFMT(mode) not in (0,stat.S_IFREG,stat.S_IFDIR)):
    raise ValueError('R12_R11_UNSAFE_ARCHIVE_MEMBER')
   total+=info.file_size
   if total>70_000_000 or info.file_size>50_000_000:raise ValueError('R12_EXPANSION_LIMIT')
  for info in z.infolist():
   out=dst.joinpath(*PurePosixPath(info.filename).parts)
   if info.is_dir():out.mkdir(parents=True,exist_ok=True);continue
   out.parent.mkdir(parents=True,exist_ok=True)
   with z.open(info) as r,out.open('xb') as w:shutil.copyfileobj(r,w)
   if out.suffix=='.command':out.chmod(0o700)
 return dst/'Stage70_V75_R11'

def inject_r12(r9):
 r9=Path(r9);p=r9/'r9_runtime_patch.py'
 src=p.read_text('utf-8','strict')
 patch=(ROOT/'r12_runtime_patch.py').read_text('utf-8','strict')
 gate=(ROOT/'r12_phase_candidate.py').read_text('utf-8','strict')
 placeholder="_R12_GATE_SOURCE = ''"
 if patch.count(placeholder)!=1:raise ValueError('R12_GATE_SOURCE_ANCHOR')
 patch=patch.replace(placeholder,'_R12_GATE_SOURCE = '+repr(gate))
 anchor='def apply_r9_runtime(project,record=None):'
 if src.count(anchor)!=1:raise ValueError('R12_R9_RUNTIME_ANCHOR')
 src=src.replace(anchor,patch+'\n\n'+anchor,1)
 anchor="    proof['r11_host_pid_phase']=apply_r11_vm(project,record)\n"
 if src.count(anchor)!=1:raise ValueError('R12_R11_HOOK_ANCHOR')
 src=src.replace(anchor,anchor+"    proof['r12_temporal_candidate']=apply_r12_paired(project,record)\n",1)
 compile(src,p.name,'exec');p.write_text(src,'utf-8')
 manifest=r9/'R9_SOURCE_SHA256.json';d=json.loads(manifest.read_text('utf-8'))
 if type(d.get('files')) is not dict or 'r9_runtime_patch.py' not in d['files']:
  raise ValueError('R12_R9_SOURCE_MANIFEST_INVALID')
 d['files']['r9_runtime_patch.py']=sha(p.read_bytes())
 manifest.write_text(json.dumps(d,indent=2,sort_keys=True)+'\n','utf-8')

def run_inner(raw,mode):
 with tempfile.TemporaryDirectory(prefix='stage70_r12_verified_r11_') as td:
  dst=Path(td);r11=extract_parent(raw,dst)
  for n,expected in HISTORICAL.items():
   inp=ROOT.parent/n
   if inp.is_symlink() or not inp.is_file() or digest(inp)!=expected:
    if mode=='review':continue
    raise ValueError('R12_HISTORICAL_EVIDENCE_REQUIRED_BEFORE_SSH:'+n)
   shutil.copyfile(inp,dst/n)
  old_path=sys.path[:];sys.path.insert(0,str(r11))
  try:
   spec=importlib.util.spec_from_file_location('r12_pinned_r11_driver',r11/'r11_driver.py')
   if spec is None or spec.loader is None:raise ValueError('R12_R11_IMPORT_FAILED')
   mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
   mod.integrity()
   prev=mod._inject_r11
   def wrapped(r9):
    v=prev(r9);inject_r12(r9);return v
   mod._inject_r11=wrapped
   args=['--mode',mode]
   if mode=='paired-diagnostic':
    if sys.platform!='darwin':raise ValueError('R12_PAIRED_REQUIRES_MACOS')
    if 'CYBERSEC_R12_PHASE_CANDIDATE' in os.environ:
     raise ValueError('R12_PHASE_OVERRIDE_ENV_FORBIDDEN')
    os.environ['CYBERSEC_R12_PHASE_CANDIDATE']='TEMPORAL_CANDIDATE_ONLY'
   try:return mod.main(args)
   finally:os.environ.pop('CYBERSEC_R12_PHASE_CANDIDATE',None)
  finally:sys.path[:]=old_path

def main(argv=None):
 ap=argparse.ArgumentParser(description='Stage70 V75 R12 A-phase-candidate / paired B diagnostic, NO-GO')
 ap.add_argument('--mode',choices=('integrity','audit','review','remote-audit','paired-diagnostic'),default='review')
 ap.add_argument('--evidence',type=Path,default=ROOT.parent/CURRENT_NAME)
 a=ap.parse_args(argv);raw=integrity()
 print('[R12] Immutable R11 exact ZIP SHA/CRC and overlay source hashes PASS',flush=True)
 if a.mode=='integrity':return 0
 if a.evidence.exists():
  print('[R12_AUDIT] '+json.dumps(audit(a.evidence),sort_keys=True),flush=True)
 elif a.mode!='review':raise ValueError('R12_CURRENT_EVIDENCE_REQUIRED_BEFORE_SSH')
 else:print('[R12_AUDIT] Latest evidence absent: REVIEW ONLY',flush=True)
 if a.mode=='audit':return 0
 if a.mode=='paired-diagnostic':
  print('[R12] A 256 only temporal candidate, B 384 unchanged FULL E2E and zero-denial. No causal/production PASS.',flush=True)
 return run_inner(raw,a.mode)

if __name__=='__main__':
 try:raise SystemExit(main())
 except (ValueError,OSError,RuntimeError,zipfile.BadZipFile,lzma.LZMAError,KeyboardInterrupt) as e:
  print('[R12] BLOCKED '+type(e).__name__+': '+str(e),file=sys.stderr,flush=True)
  raise SystemExit(4)
