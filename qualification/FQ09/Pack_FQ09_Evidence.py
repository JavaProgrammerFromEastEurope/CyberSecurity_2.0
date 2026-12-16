#!/usr/bin/env python3
"""Package exact release and evidence pairs; never delete originals."""
import os, argparse,hashlib, pathlib,zipfile,tempfile,shutil,re
p=argparse.ArgumentParser(); p.add_argument('direction'); p.add_argument('--base',default=None); a=p.parse_args()
if not re.fullmatch('[A-Za-z][A-Za-z0-9]*',a.direction): p.error('invalid direction')
b=pathlib.Path(a.base) if a.base else pathlib.Path(os.environ['HOME'])/'Documents'/'Cyber Security 2.0'; name='FQ09_'+a.direction.lower()+'_qualification.zip'; prefix='FQ09_'+a.direction.capitalize()+'_'; source=b/name
h=lambda f:hashlib.sha256(f.read_bytes()).hexdigest()
def pair(f):
 s=f.with_name(f.name+'.sha256'); 
 if s.read_text().split()[0]!=h(f): raise ValueError(f)
 with zipfile.ZipFile(f) as z:
  if z.testzip() is not None: raise ValueError(f)
 return s
side=pair(source); evidence=sorted(b.glob(prefix+'*_Evidence.zip')); 
if not evidence: raise ValueError('No Evidence found')
for e in evidence:
 pair(e)
 with zipfile.ZipFile(source) as s,zipfile.ZipFile(e) as z:
  if s.read('SHA256SUMS.txt')!=z.read('source_manifest.txt'): raise ValueError(e)
folder=pathlib.Path(tempfile.mkdtemp(prefix=prefix+'UPLOAD_',dir=b)); shutil.copy2(source,folder/source.name); shutil.copy2(side,folder/side.name)
backup=folder/(source.stem+'(backup).zip'); shutil.copy2(source,backup); backup.with_name(backup.name+'.sha256').write_text(h(backup)+'  '+backup.name+'\n')
for e in evidence:
 shutil.copy2(e,folder/e.name); shutil.copy2(pair(e),folder/(e.name+'.sha256'))
out=folder.with_suffix('.zip')
with zipfile.ZipFile(out,'x',zipfile.ZIP_DEFLATED) as z:
 for f in sorted(folder.iterdir()): z.write(f,f.name)
with zipfile.ZipFile(out) as z:
 if z.testzip() is not None or not all(z.read(f.name)==f.read_bytes() for f in folder.iterdir()): raise ValueError(out)
print(out, len(list(folder.iterdir())), 'files',h(out))
