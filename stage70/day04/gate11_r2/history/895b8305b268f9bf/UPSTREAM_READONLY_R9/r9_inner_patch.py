#!/usr/bin/env python3
"""R9 copy-only bridge: R8 -> R7 -> R6 -> R3 -> V75.
No original ZIP or extracted baseline is modified in place.
"""
from __future__ import annotations
import hashlib,json
from pathlib import Path

PIN_R8_LAUNCHER=''
PIN_R8_PATCHED_R7_LAUNCHER='6f5d650c9b6496b47884a1b800b0411eed0eab8151ac9f3741734d2b6124bd7e'
PIN_R8_PATCHED_R7_RUNTIME='b5d2beaa1366d60469ee3a18b0d4fc80d7b258d359828b7e26fe192e6891a5b6'

def sha(raw):return hashlib.sha256(raw).hexdigest()

def swap(raw,old,new,name):
 s=raw.decode('utf-8','strict')
 if s.count(old)!=1:raise ValueError('R9_COPY_PATCH_ANCHOR_'+name)
 b=s.replace(old,new,1).encode('utf-8');compile(b,name+'.py','exec');return b

def patch_r8_copy(r8):
 r8=Path(r8); launcher=r8/'r8_launcher.py';before=launcher.read_bytes()
 manifest=r8/'R8_SOURCE_SHA256.json';d=json.loads(manifest.read_text('utf-8'))
 if d.get('files',{}).get('r8_launcher.py')!=sha(before):raise ValueError('R9_R8_ORIGINAL_LAUNCHER_PIN')
 old="  shutil.copyfile(ROOT/'r8_runtime_patch.py',root/'r8_runtime_patch.py')\n  patch_r7_copy(root)\n"
 new="  shutil.copyfile(ROOT/'r8_runtime_patch.py',root/'r8_runtime_patch.py')\n  shutil.copyfile(ROOT/'r9_runtime_patch.py',root/'r9_runtime_patch.py')\n  patch_r7_copy(root)\n  from r9_inner_patch import patch_r7_for_r9\n  patch_r7_for_r9(root)\n"
 after=swap(before,old,new,'r8_dispatch')
 launcher.write_bytes(after);d['files']['r8_launcher.py']=sha(after)
 manifest.write_text(json.dumps(d,indent=2,sort_keys=True)+'\n','utf-8')
 return {'base_r8_launcher_sha256':sha(before),'patched_r8_launcher_sha256':sha(after)}

def patch_r7_for_r9(root):
 root=Path(root);la=root/'r7_launcher.py';ru=root/'r7_runtime_patch.py'
 a=la.read_bytes();b=ru.read_bytes()
 if sha(a)!=PIN_R8_PATCHED_R7_LAUNCHER or sha(b)!=PIN_R8_PATCHED_R7_RUNTIME:
  raise ValueError('R9_R8_PATCHED_R7_SOURCE_MISMATCH')
 a=swap(a,"  shutil.copyfile(ROOT/'r8_runtime_patch.py',root/'r8_runtime_patch.py')\n",
   "  shutil.copyfile(ROOT/'r8_runtime_patch.py',root/'r8_runtime_patch.py')\n  shutil.copyfile(ROOT/'r9_runtime_patch.py',root/'r9_runtime_patch.py')\n",'r7_r6_r9_copy')
 b=swap(b,"  shutil.copyfile(ROOT/'r8_runtime_patch.py',root/'r8_runtime_patch.py')\\n",
   "  shutil.copyfile(ROOT/'r8_runtime_patch.py',root/'r8_runtime_patch.py')\\n  shutil.copyfile(ROOT/'r9_runtime_patch.py',root/'r9_runtime_patch.py')\\n",'r6_r9_copy')
 b=swap(b,"  shutil.copyfile(ROOT/'r8_runtime_patch.py',r3/'r8_runtime_patch.py')\\n",
   "  shutil.copyfile(ROOT/'r8_runtime_patch.py',r3/'r8_runtime_patch.py')\\n  shutil.copyfile(ROOT/'r9_runtime_patch.py',r3/'r9_runtime_patch.py')\\n",'r3_r9_copy')
 b=swap(b,"    proof['r8_bcontrol']=apply_r8_runtime(project,record)\\n",
   "    proof['r8_bcontrol']=apply_r8_runtime(project,record)\\n    proof['r9_ajax_message_id']=apply_r9_runtime(project,record)\\n",'r9_runtime_hook')
 b=swap(b,"from r8_runtime_patch import apply_r8_runtime\\n",
   "from r8_runtime_patch import apply_r8_runtime\\nfrom r9_runtime_patch import apply_r9_runtime\\n",'r9_import_hook')
 la.write_bytes(a);ru.write_bytes(b)
 m=root/'R7_SOURCE_SHA256.json';d=json.loads(m.read_text('utf-8'))
 if d.get('files',{}).get('r7_launcher.py')!=PIN_R8_PATCHED_R7_LAUNCHER or d['files'].get('r7_runtime_patch.py')!=PIN_R8_PATCHED_R7_RUNTIME:
  raise ValueError('R9_R7_MANIFEST_PREV_SHA_MISMATCH')
 d['files']['r7_launcher.py']=sha(a);d['files']['r7_runtime_patch.py']=sha(b)
 m.write_text(json.dumps(d,indent=2,sort_keys=True)+'\n','utf-8')
 return {'r7_launcher_sha256':sha(a),'r7_runtime_sha256':sha(b)}
