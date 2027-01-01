"""Recover the exact pinned Git source from immutable historical archives."""
import io, hashlib, sys, zipfile
from pathlib import Path
root,dest=map(Path,sys.argv[1:]); raw=(root/'history/FQ09_productr4_qualification.zip').read_bytes()
if hashlib.sha256(raw).hexdigest()!='16c71d0b402b471afd1f8d936bdd4adfd443c6bd6b431303e4eb5cb920918d5d': raise ValueError('R4 pin')
with zipfile.ZipFile(io.BytesIO(raw)) as r4:
    r3raw=r4.read('history/FQ09_productr3_qualification.zip')
    if hashlib.sha256(r3raw).hexdigest()!='0705be02b85226f9260ec42a5351546bf3aa8dae2cba92ac57779cb3ead49882': raise ValueError('R3 pin')
with zipfile.ZipFile(io.BytesIO(r3raw)) as r3:
    name='history/FQ09_Product_Source_c9cb80aac257.zip'
    data=r3.read(name)
    expected=r3.read(name+'.sha256').decode().split()[0]
    if hashlib.sha256(data).hexdigest()!=expected: raise ValueError('Git source pin')
    with zipfile.ZipFile(io.BytesIO(data)) as git:
        if git.testzip() is not None or git.comment.decode()!='c9cb80aac257f803f8bad224be058f7fa8bab5b9': raise ValueError('Git source CRC or commit')
    dest.write_bytes(data)
