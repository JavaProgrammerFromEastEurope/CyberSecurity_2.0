"""R22 strict read-only recovery of original R8 evidence from immutable R21 QA chain."""
from __future__ import annotations
import hashlib,io,importlib.util,zipfile,stat
from pathlib import Path,PurePosixPath

PIN_R8='914bf0d866ce907a22a13c78d496e526fcb8cb30b4e704d82fee955b8e639687'
PIN_R8_AUDITOR='6541abfdb8113d28ab9a2f4acdf303bf768582f1cec532068816c5e5f22b3e08'
R8_FILENAME='EVIDENCE(20261127-145844).zip'
QA_CHAIN=('R20_QA_AND_EVIDENCE_IMMUTABLE.zip',
'R19_QA_AND_EVIDENCE_IMMUTABLE.zip',
'R18_QA_AND_EVIDENCE_IMMUTABLE.zip',
'R17_QA_AND_EVIDENCE_IMMUTABLE.zip',
'R16_QA_AND_EVIDENCE_IMMUTABLE.zip',
'R15_QA_AND_EVIDENCE_IMMUTABLE.zip',
'R14_QA_AND_EVIDENCE_IMMUTABLE.zip',
'R13_QA_AND_EVIDENCE_IMMUTABLE.zip',
'R12_QA_AND_EVIDENCE_IMMUTABLE.zip')

def sha(raw:bytes)->str:return hashlib.sha256(raw).hexdigest()
def sha_file(path:Path)->str:
 h=hashlib.sha256()
 with path.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()

def checked(z:zipfile.ZipFile):
 names=z.namelist()
 if len(names)!=len(set(names)) or len(names)>5500 or z.testzip() is not None:
  raise ValueError('R22_ZIP_DUPLICATE_OR_CRC')
 for m in z.infolist():
  p=PurePosixPath(m.filename);mode=(m.external_attr>>16)&65535
  if p.is_absolute() or '..' in p.parts or '\\' in m.filename or stat.S_ISLNK(mode) or m.file_size>50_000_000:
   raise ValueError('R22_ZIP_MEMBER_UNSAFE')
 return True

def restore_original_r8(r21_qa:Path)->tuple[bytes,list[dict]]:
 if r21_qa.is_symlink() or not r21_qa.is_file():raise ValueError('R22_MISSING_EXACT_R21_QA')
 cur=r21_qa.read_bytes();trace=[]
 for expected in QA_CHAIN:
  with zipfile.ZipFile(io.BytesIO(cur)) as z:
   checked(z)
   if expected not in z.namelist():raise ValueError('R22_HISTORIC_QA_CHAIN_MEMBER_MISSING:'+expected)
   child=z.read(expected)
   trace.append({'qa':expected,'sha256':sha(child),'bytes':len(child)})
   cur=child
 with zipfile.ZipFile(io.BytesIO(cur)) as z:
  checked(z)
  if R8_FILENAME not in z.namelist():raise ValueError('R22_R8_REQUIRED_FILE_MISSING_FROM_R12_QA')
  evidence=z.read(R8_FILENAME)
 if sha(evidence)!=PIN_R8:raise ValueError('R22_R8_HASH_DIFFERENT_FROM_ORIGINAL_AUDITOR')
 return evidence,trace

def original_r8_audit(blob:bytes,auditor_path:Path,temp_root:Path)->dict:
 if sha(blob)!=PIN_R8:raise ValueError('R22_R8_EVIDENCE_HASH_REFUSED')
 if auditor_path.is_symlink() or not auditor_path.is_file() or sha_file(auditor_path)!=PIN_R8_AUDITOR:
  raise ValueError('R22_ORIGINAL_R8_AUDITOR_SOURCE_HASH_REFUSED')
 dst=temp_root/R8_FILENAME
 if dst.exists() or dst.is_symlink():raise ValueError('R22_R8_DESTINATION_EXISTS')
 with dst.open('xb') as f:f.write(blob)
 dst.chmod(0o400)
 spec=importlib.util.spec_from_file_location('r22_original_unmodified_r8_auditor',auditor_path)
 if not spec or not spec.loader:raise ValueError('R22_R8_AUDITOR_IMPORT_FAILURE')
 m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 if m.PIN_EVIDENCE!=PIN_R8 or m.PIN_R7!='89e29083cead49160979e6338217f711eda232a412d293c6c278652763bc7712':
  raise ValueError('R22_R8_ORIGINAL_AUDITOR_CONSTANTS_CHANGED')
 report=m.audit(dst) # Full original R8 SHA/CRC/safety/VM-status gate.
 if report.get('original_evidence_sha256')!=PIN_R8 or report.get('result')!='BLOCKED_EXIT_4' or report.get('ajax')!='NOT_RUN':
  raise ValueError('R22_R8_AUDIT_RESULT_MISMATCH')
 return report
