"""Reviewed LAB I/O candidates. CRC and SHA run on exact bytes, not metadata caches."""
import hashlib,io,os,re,stat,zipfile
from pathlib import Path

def need(ok,why):
    if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def identity(s):return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def digest_file(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def exact(inputs,n,pins):
    """One physical archive read, SHA and full CRC on immutable same bytes."""
    v=pins[n];p=inputs/n
    need(Path(n).name==n and type(v['bytes']) is int and 0<v['bytes']<=200_000_000 and re.fullmatch('[a-f0-9]{64}',v['sha256']), 'PIN_FORMAT')
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        a=os.fstat(f.fileno());need(stat.S_ISREG(a.st_mode) and a.st_size==v['bytes'],'INPUT_PIN:'+n)
        b=f.read(v['bytes']+1);z=os.fstat(f.fileno())
        need(identity(a)==identity(z)==identity(p.lstat()) and len(b)==v['bytes'] and sha(b)==v['sha256'],'INPUT_PIN:'+n)
    with zipfile.ZipFile(io.BytesIO(b)) as z:
        infos=z.infolist();need(len(infos)<=100000,'ZIP_ENTRIES_LIMIT');need(sum(i.file_size for i in infos)<=2_000_000_000,'ZIP_EXPANSION_LIMIT')
        need(len({i.filename for i in infos})==len(infos),'ZIP_DUPLICATE')
        need(z.testzip() is None,'ZIP_CRC '+n)
    return b

def verify_export(pending, rows, hashes, expected_manifest):
    """Full member reads validate ZIP CRC; SHA and source readback remain required."""
    m='FINAL_EXPORT_SHA256SUMS.txt'
    with zipfile.ZipFile(pending) as z:
        infos=z.infolist();names=[i.filename for i in infos]
        need(len(names)==len(set(names)) and set(names)==set(hashes)|{m},'EXPORT_CRC')
        for i in infos:
            h=hashlib.sha256()
            with z.open(i) as f:
                for block in iter(lambda:f.read(1024*1024),b''):h.update(block)
            if i.filename==m:
                need(h.hexdigest()==sha(expected_manifest),'EXPORT_MANIFEST_READBACK')
            else:
                need(h.hexdigest()==hashes[i.filename] and digest_file(rows[i.filename])==hashes[i.filename],'EXPORT_READBACK')
