"""Tightly scoped, opt-in, in-memory R9 argument forwarding in R22 remote child.

This never weakens the original R8 auditor; only forwards byte-exact evidence
instead of the legacy None argument. R9/R10 source files are never modified.
"""
from __future__ import annotations
import hashlib,importlib.util,os
from pathlib import Path

NAME='r10_verified_r9_launcher'
EXPECTED_R9_LAUNCHER='144a73c3d395b2baaafc39100783373c27339504887cd672a0308627f7222325'
EXPECTED_R8='914bf0d866ce907a22a13c78d496e526fcb8cb30b4e704d82fee955b8e639687'
_MODES=('remote-audit','paired-diagnostic')
_installed=False

def _hash(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def install():
 global _installed
 if _installed:return
 real=importlib.util.spec_from_file_location
 def scoped_spec(name,location,*args,**kwargs):
  spec=real(name,location,*args,**kwargs)
  if name!=NAME:return spec
  p=Path(location)
  if (p.name!='r9_launcher.py' or p.is_symlink() or
       not p.is_file() or _hash(p)!=EXPECTED_R9_LAUNCHER):
   raise ValueError('R22_R9_LAUNCHER_SOURCE_PIN_REFUSED')
  if not spec or not spec.loader:raise ValueError('R22_R9_IMPORT_SPEC_MISSING')
  original_loader=spec.loader
  class VerifiedLoader:
   def create_module(self,spec):
    method=getattr(original_loader,'create_module',None)
    return method(spec) if method else None
   def exec_module(self,module):
    original_loader.exec_module(module)
    if module.PIN_R8!='702b3720f614ee5781ddb6de8a25eb3b2c674497b68b13be701a321fc814b5dc':
     raise ValueError('R22_R9_R8_ORIGINAL_SOURCE_PIN_CHANGED')
    unmodified=module.run_inner
    def with_verified_r8(mode,r8_evidence=None):
     if mode in _MODES:
      if r8_evidence is not None:raise ValueError('R22_UNEXPECTED_EXTERNAL_R8_OVERRIDE')
      path_string=os.environ.get('R22_VERIFIED_R8_EVIDENCE')
      if not path_string:raise ValueError('R22_R8_EVIDENCE_PATH_MISSING')
      path=Path(path_string)
      if path.is_symlink() or not path.is_file() or _hash(path)!=EXPECTED_R8:
       raise ValueError('R22_R8_EVIDENCE_SHA256_MISMATCH_BEFORE_R9')
      print('[R22_R8_FORWARD] SHA_PINNED_ORIGINAL_R8_EVIDENCE_TO_UNMODIFIED_R9_AUDITOR',flush=True)
      return unmodified(mode,r8_evidence=path)
     return unmodified(mode,r8_evidence=r8_evidence)
    with_verified_r8._r22_verified_forwarding=True
    module.run_inner=with_verified_r8
  spec.loader=VerifiedLoader()
  return spec
 importlib.util.spec_from_file_location=scoped_spec
 _installed=True
