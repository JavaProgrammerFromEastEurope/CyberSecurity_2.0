#!/bin/bash
set -euo pipefail
command -v python3 >/dev/null 2>&1 || { echo 'Python 3 required; no installation attempted.' >&2; exit 4; }
exec python3 -I -B - "$@" <<'PYCODE'
import argparse,hashlib,io,json,os,pathlib,re,stat,subprocess,sys,tempfile,zipfile
P=pathlib.Path
BASE='Stage70_DAY04_GATE11_RAW_EVIDENCE_AND_VENDOR_CHAIN_RECOVERY_R3'
PINS={'SOURCE_LT10MB': (9999904, '1819ccdeee8bd2f0d087cce5b4ec51d12c9d4ab553fabceee862359a4628b0f4'), 'QA_AND_EVIDENCE': (9992443, '927e2916c97bcbe96c6a68cebff4b986caacecca6c0ad4f976924ce50e8c9e58'), 'SHA256_CHECKSUM': (9999374, '9086e8fe116222b502397ffdc72e73182e6af1ede10da620e06e813a29163d3f')}
EXPECTED=['DEPENDENCIES_R3.json', 'QA_INDEX.json', 'R3_SHA256SUMS.txt', 'README_R3.md', 'gate11_event_recovery.py', 'guest_loaded_policy_observe.py', 'previous_r2_checksum.zip', 'previous_r2_launcher.command', 'raw_recovery.py', 'run_r3.py', 'test_raw_recovery.py', 'test_run_r3.py']

def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok,msg):
 if not ok:raise ValueError(msg)
def read(p,n):
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,'rb') as f:
  s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_size==n,'SIZE_OR_FILE_TYPE');b=f.read(n+1);need(len(b)==n,'SIZE_CHANGED');return b
def resolve(root,key):
 size,h=PINS[key];found=[]
 for i,p in enumerate(root.iterdir()):
  need(i<20000,'DIR_LIMIT')
  if p.suffix.lower()=='.zip' and p.is_file() and not p.is_symlink() and p.stat().st_size==size:found.append(p)
 need(len(found)<=128,'CANDIDATE_LIMIT')
 for p in sorted(found,key=lambda p:(p.name!=BASE+'_'+key+'.zip',p.name)):
  b=read(p,size)
  if sha(b)==h:
   with zipfile.ZipFile(io.BytesIO(b)) as z:
    info=z.infolist();need(len(info)<=100000 and sum(x.file_size for x in info)<=1000000000,'ZIP_BUDGET');need(z.testzip() is None,'ZIP_CRC')
   print(key+': SHA256 AND CRC PASS',flush=True);return b
 raise ValueError('EXACT_RELEASE_ARCHIVE_NOT_FOUND: '+key+' '+h)
p=argparse.ArgumentParser(description='R3 verified offline launcher; never installs or mutates guest')
p.add_argument('--archive-dir',type=P,default=P.home()/'Downloads');p.add_argument('--out',type=P,default=P.home()/'Documents/CyberSecurity_2.0/PREFLIGHT_EVIDENCE')
m=p.add_mutually_exclusive_group(required=True);m.add_argument('--audit-only',action='store_true');m.add_argument('--regression',action='store_true');m.add_argument('--full-offline',action='store_true')
a=p.add_mutually_exclusive_group();a.add_argument('--raw-intake-archive',type=P);a.add_argument('--raw-parts',type=P);p.add_argument('--raw-index-sha256');a=p.parse_args()
if bool(a.raw_parts)!=bool(a.raw_index_sha256):p.error('raw-parts requires index SHA256')
if a.full_offline and not (a.raw_parts or a.raw_intake_archive):p.error('full-offline requires explicit exact original or parts')
try:
 root=a.archive_dir.absolute();need(root.is_dir() and root.resolve()==root,'ARCHIVE_DIR');out=a.out.absolute();need(out.resolve()==out,'OUTPUT_ALIAS')
 with tempfile.TemporaryDirectory(prefix='day04-r3-launch-') as td:
  d=P(td).resolve();s=d/'source.zip';q=d/'qa.zip';s.write_bytes(resolve(root,'SOURCE_LT10MB'));q.write_bytes(resolve(root,'QA_AND_EVIDENCE'));b=resolve(root,'SHA256_CHECKSUM')
  with zipfile.ZipFile(io.BytesIO(b)) as z:
   infos=z.infolist();need(set(x.filename for x in infos)==set(EXPECTED) and len(infos)==len(EXPECTED),'R3_NAMES');need(all(not stat.S_ISLNK(x.external_attr>>16) for x in infos),'R3_SYMLINK');files={x.filename:z.read(x) for x in infos}
  manifest=files.pop('R3_SHA256SUMS.txt');rows={}
  for line in manifest.decode().splitlines():
   h,n=line.split('  ',1);need(n not in rows and n in files and sha(files[n])==h,'R3_MANIFEST_ENTRY');rows[n]=h
  need(set(rows)==set(files),'R3_MANIFEST_COVERAGE');print('R3 MANIFEST: '+str(len(rows))+'/'+str(len(rows)),flush=True)
  bundle=d/'bundle';bundle.mkdir(mode=0o700)
  for n,b in files.items():(bundle/n).write_bytes(b)
  cmd=[sys.executable,'-I','-B','-c','import sys,runpy;sys.path.insert(0,sys.argv[1]);sys.argv=sys.argv[1:];runpy.run_module("run_r3",run_name="__main__")',str(bundle),'--verified-bundle-dir',str(bundle),'--source-zip',str(s),'--qa-zip',str(q),'--archive-dir',str(root),'--out',str(out),'--audit-only' if a.audit_only else '--regression' if a.regression else '--full-offline']
  if a.raw_intake_archive:cmd+=['--raw-intake-archive',str(a.raw_intake_archive.absolute())]
  if a.raw_parts:cmd+=['--raw-parts',str(a.raw_parts.absolute()),'--raw-index-sha256',a.raw_index_sha256]
  rc=subprocess.run(cmd,check=False).returncode
  print('DAY04_GATE11_R3_EXIT_CODE='+str(rc),flush=True);sys.exit(rc if rc else 4)
except (OSError,ValueError,TypeError,zipfile.BadZipFile) as ex:print('BLOCKED: '+type(ex).__name__+': '+str(ex),file=sys.stderr);sys.exit(4)
PYCODE
