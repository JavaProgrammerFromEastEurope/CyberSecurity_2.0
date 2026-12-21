#!/usr/bin/env python3
"""Build cumulative R21 source, immutable QA/evidence, and SHA ZIP (<10,000,000 bytes)."""
from pathlib import Path
import hashlib, json, zipfile, shutil
ROOT=Path('/mnt/data/r21_work'); REL=ROOT/'release'; SRC=REL/'Stage70_V75_Mandatory_AJAX_R21_LT10MB'; QA=REL/'QA'
OUT=Path('/mnt/data')
BASE='Stage70_V75_Mandatory_AJAX_R21_LT10MB'
QABASE='Stage70_V75_Mandatory_AJAX_R21_QA_AND_EVIDENCE'
MAIN=OUT/(BASE+'.zip'); QAZIP=OUT/(QABASE+'.zip'); CHECK=OUT/(BASE+'_SHA256_CHECKSUM.zip')
VERSION='stage70-r21-release-attestation-v1'
STORED={'.zip'}
def digest(path):
 h=hashlib.sha256()
 with path.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
 return h.hexdigest()
def include(p):
 return p.is_file() and not p.is_symlink() and '__pycache__' not in p.parts and not p.name.endswith('.pyc') and not p.name.endswith('.lock')
def add_file(z,path,arc):
 info=zipfile.ZipInfo(str(arc).replace('\\','/'),date_time=(2026,11,28,12,0,0));info.create_system=3;info.external_attr=0o100644<<16
 info.compress_type=zipfile.ZIP_STORED if path.suffix=='.zip' else zipfile.ZIP_DEFLATED
 with path.open('rb') as f: z.writestr(info,f.read(),compress_type=info.compress_type,compresslevel=6)
def create(path,paths):
 with zipfile.ZipFile(path,'w',allowZip64=False) as z:
  for p,arc in sorted(paths,key=lambda x:str(x[1])):add_file(z,p,arc)
 with zipfile.ZipFile(path) as z:
  assert z.testzip() is None
 assert path.stat().st_size<10_000_000,(path,path.stat().st_size)
def qa_contents():
 return [(p,p.relative_to(REL)) for p in REL.rglob('*') if include(p) and not p.is_relative_to(SRC)]
def main():
 results=json.loads((QA/'R21_STRICT_REGRESSION/SUMMARY.json').read_text())
 assert results['all_pass'] and results['total_test_executions']==3*459
 attest={'schema':VERSION,'stage70':'BLOCKED/NO-GO','production':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED',
   'tested_ubuntu_r21':'NOT_RUN','real_mac_yes':'NOT_VERIFIED','remote_quiescence':'UNVERIFIED','matrix':'BLOCKED_INCOMPLETE',
   'three_strict_local_rounds':3,'test_executions':results['total_test_executions'],'source_parent_sha256':digest(SRC/'r20_exact.zip'),
   'evidence_sha256':digest(REL/'EVIDENCE(20261128-095408).zip'),'parent_qa_sha256':digest(REL/'R20_QA_AND_EVIDENCE_IMMUTABLE.zip'),
   'manual_tokens':['READONLY','APPLY','256','384','LAB','SNAPSHOT','YES'],
   'mandatory_ajax_lab_positive':['WebDriver Firefox Headless','AJAX completed','R9 message-ID scoped URLs','Second Passive drained','B=384 zero PID denials'],
   'remote_runner':'UNCHANGED_R20_R19_R10_R9_FAIL_CLOSED'}
 (QA/'R21_RELEASE_ATTESTATION.json').write_text(json.dumps(attest,indent=2,sort_keys=True)+'\n')
 # A per-file QA manifest, with no self reference.
 paths=[(str(p.relative_to(REL)),digest(p)) for p in REL.rglob('*') if include(p) and not p.is_relative_to(SRC) and p.name!='R21_QA_FILE_SHA256.json' and p.name!='R21_FILE_SHA256SUMS.txt']
 (QA/'R21_QA_FILE_SHA256.json').write_text(json.dumps({'schema':'stage70-r21-qa-file-sha256-v1','files':dict(sorted(paths))},indent=2,sort_keys=True)+'\n')
 # All existing QA + source + evidence recorded in independent ledger.
 all_files=[p for p in REL.rglob('*') if include(p) and p.name!='R21_FILE_SHA256SUMS.txt']
 (QA/'R21_FILE_SHA256SUMS.txt').write_text(''.join(f'{digest(p)}  {p.relative_to(REL)}\n' for p in sorted(all_files)),'utf8')
 create(MAIN,[(p,p.relative_to(REL)) for p in SRC.rglob('*') if include(p)])
 create(QAZIP,qa_contents())
 a=OUT/(BASE+'.zip.sha256');b=OUT/(QABASE+'.zip.sha256')
 a.write_text(f'{digest(MAIN)}  {MAIN.name}\n');b.write_text(f'{digest(QAZIP)}  {QAZIP.name}\n')
 create(CHECK,[(a,a.name),(b,b.name)])
 summary={'schema':VERSION,'archives':[{ 'file':p.name,'bytes':p.stat().st_size,'sha256':digest(p),'zip_crc':'PASS','lt_10_000_000':True} for p in [MAIN,QAZIP,CHECK]],'attestation':attest}
 (OUT/'Stage70_V75_R21_RELEASE_VALIDATION.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
 print(json.dumps(summary['archives'],indent=2,ensure_ascii=False))
if __name__=='__main__':main()
