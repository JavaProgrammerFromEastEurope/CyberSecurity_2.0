"""Recover pinned Git source through exact historical R6/R5/R4/R3 originals."""
import io,hashlib,sys,zipfile
from pathlib import Path
root,dest=map(Path,sys.argv[1:]); raw=(root/'history/FQ09_productr8_qualification.zip').read_bytes()
for pin,name in [('e81de52cf1e3d5f567388cd54216151a6a366fd0619f5bbf5cfcfbd1543bfaa9','history/FQ09_productr7_qualification.zip'),('c43f0320c3728df69aab1732c5100543be85f7d6e8c2435b3e29ba27c99df367','history/FQ09_productr6_qualification.zip'),('896c07783e4211c20e4a200b83072569806d29d3267d1b6f6ab15dd81dcec21b','history/FQ09_productr5_qualification.zip'),('95e89bc66ec2279d3a71253b6b32e9b5337de535cc1e45d8c50e3b6c4521b87e','history/FQ09_productr4_qualification.zip'),('16c71d0b402b471afd1f8d936bdd4adfd443c6bd6b431303e4eb5cb920918d5d','history/FQ09_productr3_qualification.zip'),('0705be02b85226f9260ec42a5351546bf3aa8dae2cba92ac57779cb3ead49882','history/FQ09_Product_Source_c9cb80aac257.zip')]:
    if hashlib.sha256(raw).hexdigest()!=pin:raise ValueError('historical pin')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:raw=z.read(name)
if hashlib.sha256(raw).hexdigest()!='5291921d4294262580d842a0ad4ed39d3edd6206dcc548cdd8fe70365a8209d0':raise ValueError('Git source pin')
with zipfile.ZipFile(io.BytesIO(raw)) as z:
    if z.testzip() is not None or z.comment.decode()!='c9cb80aac257f803f8bad224be058f7fa8bab5b9':raise ValueError('Git source CRC or commit')
dest.write_bytes(raw)
